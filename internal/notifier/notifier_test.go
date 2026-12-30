package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/model"
)

// newTestAlert creates a sample alert for testing.
func newTestAlert() *model.Alert {
	return &model.Alert{
		AlertName: "HighCPUUsage",
		Severity:  "critical",
		Status:    "firing",
		Namespace: "production",
		Pod:       "api-server-7d8f9c-xk2lp",
		Node:      "worker-node-03",
		StartsAt:  time.Now().Add(-30 * time.Minute),
		Labels:    map[string]string{"alertname": "HighCPUUsage", "severity": "critical"},
		Annotations: map[string]string{
			"summary":     "CPU usage above 95%",
			"description": "Pod api-server has been using >95% CPU for 30 minutes",
		},
	}
}

// newTestResult creates a sample analysis result for testing.
func newTestResult() *model.AnalysisResult {
	return &model.AnalysisResult{
		Alert:               newTestAlert(),
		SeverityAssessment:  "Critical - immediate attention required. CPU saturation may cause request timeouts.",
		RootCauseHypothesis: "Likely a memory leak causing excessive GC pressure, or a hot loop in the request handler.",
		RelatedMetrics: []string{
			"container_cpu_usage_seconds_total{pod='api-server-7d8f9c-xk2lp'}",
			"container_memory_working_set_bytes{pod='api-server-7d8f9c-xk2lp'}",
			"go_gc_duration_seconds{pod='api-server-7d8f9c-xk2lp'}",
		},
		SuggestedActions: []string{
			"Check pod logs for error patterns",
			"Review recent deployments for regressions",
			"Scale up pod resources or add HPA",
			"Profile the application for hot paths",
		},
		ConfidenceScore: 0.85,
		AnalysisTime:    time.Now(),
	}
}

// ---------------------------------------------------------------------------
// Factory / Config tests
// ---------------------------------------------------------------------------

func TestNewNotifier(t *testing.T) {
	tests := []struct {
		name     string
		cfg      Config
		wantErr  bool
		wantType string
	}{
		{
			name: "feishu notifier",
			cfg: Config{
				WebhookURL: "https://open.feishu.cn/open-apis/bot/v2/hook/abc123",
				Platform:   "feishu",
				Enabled:    true,
				Timeout:    5 * time.Second,
			},
			wantType: "*notifier.FeishuNotifier",
		},
		{
			name: "lark alias",
			cfg: Config{
				WebhookURL: "https://open.larksuite.com/open-apis/bot/v2/hook/abc123",
				Platform:   "lark",
				Enabled:    true,
			},
			wantType: "*notifier.FeishuNotifier",
		},
		{
			name: "slack notifier",
			cfg: Config{
				WebhookURL: "https://hooks.slack.com/services/T00/B00/xxxx",
				Platform:   "slack",
				Enabled:    true,
			},
			wantType: "*notifier.SlackNotifier",
		},
		{
			name: "dingtalk notifier",
			cfg: Config{
				WebhookURL: "https://oapi.dingtalk.com/robot/send?access_token=xxx",
				Platform:   "dingtalk",
				Enabled:    true,
			},
			wantType: "*notifier.DingTalkNotifier",
		},
		{
			name:    "disabled notifier",
			cfg:     Config{Enabled: false, Platform: "slack"},
			wantErr: true,
		},
		{
			name:    "empty platform",
			cfg:     Config{WebhookURL: "https://example.com/hook", Enabled: true},
			wantErr: true,
		},
		{
			name:    "empty webhook URL",
			cfg:     Config{Platform: "slack", Enabled: true},
			wantErr: true,
		},
		{
			name:    "invalid webhook URL",
			cfg:     Config{WebhookURL: "not-a-url", Platform: "slack", Enabled: true},
			wantErr: true,
		},
		{
			name:    "unsupported platform",
			cfg:     Config{WebhookURL: "https://example.com/hook", Platform: "teams", Enabled: true},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := NewNotifier(tt.cfg)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, n)
		})
	}
}

// ---------------------------------------------------------------------------
// URL validation tests
// ---------------------------------------------------------------------------

func TestValidateWebhookURL(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"valid https", "https://hooks.slack.com/services/T/B/X", false},
		{"valid http", "http://localhost:8080/webhook", false},
		{"empty", "", true},
		{"no scheme", "hooks.slack.com/services", true},
		{"ftp scheme", "ftp://example.com/hook", true},
		{"no host", "https:///path", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWebhookURL(tt.url)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// FormatAnalysisResult tests
// ---------------------------------------------------------------------------

func TestFormatAnalysisResult(t *testing.T) {
	result := newTestResult()
	text := FormatAnalysisResult(result)

	assert.Contains(t, text, "HighCPUUsage")
	assert.Contains(t, text, "critical")
	assert.Contains(t, text, "production")
	assert.Contains(t, text, "Severity Assessment")
	assert.Contains(t, text, "Root Cause Hypothesis")
	assert.Contains(t, text, "Related Metrics")
	assert.Contains(t, text, "Suggested Actions")
	assert.Contains(t, text, "85%")
}

func TestFormatAnalysisResult_Nil(t *testing.T) {
	text := FormatAnalysisResult(nil)
	assert.Contains(t, text, "No analysis result")
}

// ---------------------------------------------------------------------------
// Feishu notifier tests
// ---------------------------------------------------------------------------

func TestFeishuNotifier_Send(t *testing.T) {
	var receivedBody map[string]interface{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))

		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"code": 0, "msg": "ok"}`))
	}))
	defer server.Close()

	logger := zap.NewNop()
	notifier, err := NewNotifier(Config{
		WebhookURL: server.URL,
		Platform:   "feishu",
		Enabled:    true,
		Timeout:    5 * time.Second,
	}, WithLogger(logger), WithAllowPrivateIPs(true), WithBaseBackoff(5*time.Millisecond))
	require.NoError(t, err)

	err = notifier.Send(context.Background(), newTestResult())
	require.NoError(t, err)

	// Verify message structure
	assert.Equal(t, "interactive", receivedBody["msg_type"])
	card, ok := receivedBody["card"].(map[string]interface{})
	require.True(t, ok, "card should be a map")
	assert.NotNil(t, card["header"])
	assert.NotNil(t, card["elements"])
}

func TestFeishuNotifier_BuildCard(t *testing.T) {
	logger := zap.NewNop()
	notifier := &FeishuNotifier{logger: logger}
	result := newTestResult()

	card := notifier.buildCard(result)

	assert.Equal(t, "red", card.Header.Template)
	assert.Contains(t, card.Header.Title.Content, "HighCPUUsage")
	assert.Contains(t, card.Header.Title.Content, "CRITICAL")
	assert.True(t, len(card.Elements) > 0)
}

// ---------------------------------------------------------------------------
// Slack notifier tests
// ---------------------------------------------------------------------------

func TestSlackNotifier_Send(t *testing.T) {
	var receivedBody map[string]interface{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	logger := zap.NewNop()
	notifier, err := NewNotifier(Config{
		WebhookURL: server.URL,
		Platform:   "slack",
		Enabled:    true,
		Timeout:    5 * time.Second,
	}, WithLogger(logger), WithAllowPrivateIPs(true), WithBaseBackoff(5*time.Millisecond))
	require.NoError(t, err)

	err = notifier.Send(context.Background(), newTestResult())
	require.NoError(t, err)

	blocks, ok := receivedBody["blocks"].([]interface{})
	require.True(t, ok, "blocks should be an array")
	assert.True(t, len(blocks) > 0)

	// First block should be header
	firstBlock := blocks[0].(map[string]interface{})
	assert.Equal(t, "header", firstBlock["type"])
}

func TestSlackNotifier_BuildMessage(t *testing.T) {
	logger := zap.NewNop()
	notifier := &SlackNotifier{logger: logger}
	result := newTestResult()

	msg := notifier.buildMessage(result)

	assert.True(t, len(msg.Blocks) > 0)
	assert.Equal(t, "header", msg.Blocks[0].Type)

	// Check that divider blocks exist
	hasDivider := false
	hasContext := false
	for _, block := range msg.Blocks {
		if block.Type == "divider" {
			hasDivider = true
		}
		if block.Type == "context" {
			hasContext = true
		}
	}
	assert.True(t, hasDivider, "should have divider blocks")
	assert.True(t, hasContext, "should have context block")
}

// ---------------------------------------------------------------------------
// DingTalk notifier tests
// ---------------------------------------------------------------------------

func TestDingTalkNotifier_Send(t *testing.T) {
	var receivedBody map[string]interface{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	logger := zap.NewNop()
	notifier, err := NewNotifier(Config{
		WebhookURL: server.URL,
		Platform:   "dingtalk",
		Enabled:    true,
		Timeout:    5 * time.Second,
	}, WithLogger(logger), WithAllowPrivateIPs(true), WithBaseBackoff(5*time.Millisecond))
	require.NoError(t, err)

	err = notifier.Send(context.Background(), newTestResult())
	require.NoError(t, err)

	assert.Equal(t, "markdown", receivedBody["msgtype"])
	markdown, ok := receivedBody["markdown"].(map[string]interface{})
	require.True(t, ok, "markdown should be a map")
	assert.NotEmpty(t, markdown["title"])
	assert.NotEmpty(t, markdown["text"])

	text := markdown["text"].(string)
	assert.Contains(t, text, "HighCPUUsage")
	assert.Contains(t, text, "基本信息")
	assert.Contains(t, text, "严重性评估")
	assert.Contains(t, text, "根因假设")
	assert.Contains(t, text, "处置建议")
}

// ---------------------------------------------------------------------------
// MultiNotifier tests
// ---------------------------------------------------------------------------

func TestMultiNotifier_Send_AllSucceed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	logger := zap.NewNop()
	testClient := newPooledHTTPClient(true)
	n1 := &FeishuNotifier{webhookURL: server.URL, timeout: 5 * time.Second, client: testClient, logger: logger}
	n2 := &SlackNotifier{webhookURL: server.URL, timeout: 5 * time.Second, client: testClient, logger: logger}

	multi := NewMultiNotifier(n1, n2)
	err := multi.Send(context.Background(), newTestResult())
	require.NoError(t, err)
}

func TestMultiNotifier_Send_PartialFailure(t *testing.T) {
	successServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer successServer.Close()

	failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"ok": false, "error": "invalid_payload"}`))
	}))
	defer failServer.Close()

	logger := zap.NewNop()
	testClient := newPooledHTTPClient(true)
	n1 := &FeishuNotifier{webhookURL: successServer.URL, timeout: 5 * time.Second, client: testClient, logger: logger}
	n2 := &SlackNotifier{webhookURL: failServer.URL, timeout: 5 * time.Second, client: testClient, logger: logger}

	multi := NewMultiNotifier(n1, n2)
	err := multi.Send(context.Background(), newTestResult())

	// Should return error since one notifier failed
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "1/2 notifiers failed")
}

func TestMultiNotifier_Send_Empty(t *testing.T) {
	multi := NewMultiNotifier()
	err := multi.Send(context.Background(), newTestResult())
	assert.NoError(t, err)
}

func TestMultiNotifier_Len(t *testing.T) {
	logger := zap.NewNop()
	n1 := &FeishuNotifier{logger: logger}
	n2 := &SlackNotifier{logger: logger}

	multi := NewMultiNotifier(n1, n2)
	assert.Equal(t, 2, multi.Len())

	multi.Add(&DingTalkNotifier{logger: logger})
	assert.Equal(t, 3, multi.Len())
}

// ---------------------------------------------------------------------------
// Retry logic tests
// ---------------------------------------------------------------------------

func TestSendWithRetry_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	logger := zap.NewNop()
	req, _ := http.NewRequest(http.MethodPost, server.URL, nil)
	client := &http.Client{Timeout: 5 * time.Second}

	err := sendWithRetry(context.Background(), client, req, logger)
	assert.NoError(t, err)
}

func TestSendWithRetry_EventualSuccess(t *testing.T) {
	var callCount atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := callCount.Add(1)
		if count < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	logger := zap.NewNop()
	body := []byte(`{"test": true}`)
	req, _ := http.NewRequest(http.MethodPost, server.URL, io.NopCloser(
		io.NewSectionReader(readerAt(body), 0, int64(len(body))),
	))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytesReader(body)), nil
	}
	client := &http.Client{Timeout: 5 * time.Second}

	err := sendWithRetry(context.Background(), client, req, logger)
	assert.NoError(t, err)
	assert.Equal(t, int32(3), callCount.Load())
}

func TestSendWithRetry_NonRetryableError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	logger := zap.NewNop()
	req, _ := http.NewRequest(http.MethodPost, server.URL, nil)
	client := &http.Client{Timeout: 5 * time.Second}

	err := sendWithRetry(context.Background(), client, req, logger)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "non-retryable")
}

// ---------------------------------------------------------------------------
// Severity color/badge helpers
// ---------------------------------------------------------------------------

func TestSeverityColor(t *testing.T) {
	assert.Equal(t, "red", severityColor("critical"))
	assert.Equal(t, "orange", severityColor("warning"))
	assert.Equal(t, "blue", severityColor("info"))
	assert.Equal(t, "grey", severityColor("unknown"))
}

func TestSeverityEmoji(t *testing.T) {
	assert.Equal(t, "🔴", severityEmoji("critical"))
	assert.Equal(t, "🟠", severityEmoji("warning"))
	assert.Equal(t, "🔵", severityEmoji("info"))
}

func TestSeverityBadge(t *testing.T) {
	assert.Equal(t, "🔴", severityBadge("critical"))
	assert.Equal(t, "🟠", severityBadge("warning"))
	assert.Equal(t, "🔵", severityBadge("info"))
}

// ---------------------------------------------------------------------------
// Helpers for tests
// ---------------------------------------------------------------------------

// bytesReader returns a *bytes.Reader for the given bytes.
func bytesReader(b []byte) *bytesReaderWrapper {
	return &bytesReaderWrapper{data: b, pos: 0}
}

type bytesReaderWrapper struct {
	data []byte
	pos  int
}

func (r *bytesReaderWrapper) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

// readerAt wraps bytes for io.SectionReader usage.
type readerAtBytes struct {
	data []byte
}

func readerAt(b []byte) *readerAtBytes {
	return &readerAtBytes{data: b}
}

func (r *readerAtBytes) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(r.data)) {
		return 0, io.EOF
	}
	n := copy(p, r.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// Ensure all notifiers implement the interface
var (
	_ Notifier = (*FeishuNotifier)(nil)
	_ Notifier = (*SlackNotifier)(nil)
	_ Notifier = (*DingTalkNotifier)(nil)
)

// ---------------------------------------------------------------------------
// Slice 2: Nil guard, HTTP 200 business errors, Card schema, Signing, SSRF, Race, Policy
// ---------------------------------------------------------------------------

func TestNotifiers_NilAlertDoesNotPanic(t *testing.T) {
	testClient := newPooledHTTPClient(true)
	notifiers := []Notifier{
		&FeishuNotifier{webhookURL: "http://127.0.0.1:1", client: testClient, logger: zap.NewNop()},
		&SlackNotifier{webhookURL: "http://127.0.0.1:1", client: testClient, logger: zap.NewNop()},
		&DingTalkNotifier{webhookURL: "http://127.0.0.1:1", client: testClient, logger: zap.NewNop()},
	}

	for _, n := range notifiers {
		assert.NotPanics(t, func() {
			err := n.Send(context.Background(), nil)
			assert.Error(t, err)
		})
		assert.NotPanics(t, func() {
			err := n.Send(context.Background(), &model.AnalysisResult{Alert: nil})
			assert.Error(t, err)
		})
	}
}

func TestFeishuNotifier_HTTP200BusinessErrorReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":19024,"msg":"Key Words Not Found"}`))
	}))
	defer srv.Close()

	n, err := NewNotifier(Config{
		WebhookURL: srv.URL,
		Platform:   "feishu",
		Enabled:    true,
		Timeout:    2 * time.Second,
	}, WithAllowPrivateIPs(true), WithBaseBackoff(5*time.Millisecond))
	require.NoError(t, err)

	err = n.Send(context.Background(), newTestResult())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "19024")
}

func TestDingTalkNotifier_HTTP200BusinessErrorReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":310000,"errmsg":"sign not match"}`))
	}))
	defer srv.Close()

	n, err := NewNotifier(Config{
		WebhookURL: srv.URL,
		Platform:   "dingtalk",
		Enabled:    true,
		Timeout:    2 * time.Second,
	}, WithAllowPrivateIPs(true), WithBaseBackoff(5*time.Millisecond))
	require.NoError(t, err)

	err = n.Send(context.Background(), newTestResult())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "310000")
}

func TestFeishuNotifier_NoteCardSchemaMatchesSpec(t *testing.T) {
	fn := &FeishuNotifier{logger: zap.NewNop()}
	card := fn.buildCard(newTestResult())

	raw, err := json.Marshal(card)
	require.NoError(t, err)

	var decoded struct {
		Elements []map[string]any `json:"elements"`
	}
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.NotEmpty(t, decoded.Elements)

	note := decoded.Elements[len(decoded.Elements)-1]
	assert.Equal(t, "note", note["tag"])

	noteElems, ok := note["elements"].([]any)
	require.True(t, ok)
	require.Len(t, noteElems, 1)

	elem, ok := noteElems[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "plain_text", elem["tag"])
	assert.Contains(t, elem["content"], "分析时间:")
	_, hasNestedText := elem["text"]
	assert.False(t, hasNestedText, "note.elements item must NOT contain nested 'text' object")
}

func TestFeishuAndDingTalk_HMACSigning(t *testing.T) {
	t.Run("feishu signing adds timestamp and valid sign", func(t *testing.T) {
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			data, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(data, &body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":0,"msg":"ok"}`))
		}))
		defer srv.Close()

		const secret = "feishu-test-secret"
		n, err := NewNotifier(Config{
			WebhookURL: srv.URL,
			Platform:   "feishu",
			Secret:     secret,
			Enabled:    true,
		}, WithAllowPrivateIPs(true))
		require.NoError(t, err)

		require.NoError(t, n.Send(context.Background(), newTestResult()))
		tsStr, _ := body["timestamp"].(string)
		signGot, _ := body["sign"].(string)
		require.NotEmpty(t, tsStr)
		require.NotEmpty(t, signGot)

		ts, err := strconv.ParseInt(tsStr, 10, 64)
		require.NoError(t, err)
		assert.Equal(t, signFeishu(secret, ts), signGot)
	})

	t.Run("dingtalk signing appends timestamp and valid sign query params", func(t *testing.T) {
		var gotTS, gotSign string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotTS = r.URL.Query().Get("timestamp")
			gotSign = r.URL.Query().Get("sign")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
		}))
		defer srv.Close()

		const secret = "dingtalk-test-secret"
		n, err := NewNotifier(Config{
			WebhookURL: srv.URL + "/robot/send?access_token=dummy",
			Platform:   "dingtalk",
			Secret:     secret,
			Enabled:    true,
		}, WithAllowPrivateIPs(true))
		require.NoError(t, err)

		require.NoError(t, n.Send(context.Background(), newTestResult()))
		require.NotEmpty(t, gotTS)
		require.NotEmpty(t, gotSign)

		ts, err := strconv.ParseInt(gotTS, 10, 64)
		require.NoError(t, err)
		signedURL, err := signDingTalkURL(srv.URL+"/robot/send?access_token=dummy", secret, ts)
		require.NoError(t, err)
		assert.Contains(t, signedURL, "timestamp="+gotTS)
	})
}

func TestSSRFProtection_BlocksMetadataAndLoopbackByDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Default NewNotifier must block 127.0.0.1 loopback.
	loopbackNotifier, err := NewNotifier(Config{
		WebhookURL: srv.URL,
		Platform:   "slack",
		Enabled:    true,
		Timeout:    2 * time.Second,
	})
	require.NoError(t, err)

	err = loopbackNotifier.Send(context.Background(), newTestResult())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSSRFBlocked)

	// Default NewNotifier must block cloud metadata IP 169.254.169.254.
	metaNotifier, err := NewNotifier(Config{
		WebhookURL: "http://169.254.169.254/latest/meta-data/",
		Platform:   "slack",
		Enabled:    true,
		Timeout:    2 * time.Second,
	})
	require.NoError(t, err)

	err = metaNotifier.Send(context.Background(), newTestResult())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSSRFBlocked)

	// Verify ValidateOutboundIP blocks all private/internal/link-local/multicast/unspecified ranges.
	blockedIPs := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"fe80::1",
		"fc00::1",
		"100.100.100.200",
		"224.0.0.1",
		"0.0.0.0",
	}
	for _, raw := range blockedIPs {
		ip := net.ParseIP(raw)
		require.NotNil(t, ip, "failed to parse IP %s", raw)
		assert.ErrorIs(t, ValidateOutboundIP(ip), ErrSSRFBlocked, "IP %s must be blocked", raw)
	}
	assert.NoError(t, ValidateOutboundIP(net.ParseIP("8.8.8.8")), "public IP should be allowed")
}

func TestSendWithRetry_PerAttemptTimeoutDoesNotStarveRetries(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			// Slow first attempt exceeds per-attempt timeout.
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	n, err := NewNotifier(Config{
		WebhookURL: srv.URL,
		Platform:   "slack",
		Enabled:    true,
		Timeout:    60 * time.Millisecond,
	}, WithAllowPrivateIPs(true), WithBaseBackoff(10*time.Millisecond))
	require.NoError(t, err)

	err = n.Send(context.Background(), newTestResult())
	require.NoError(t, err, "second attempt should succeed with a fresh per-attempt timeout")
	assert.Equal(t, int32(2), attempts.Load())
}

func TestMultiNotifier_ConcurrentAddAndSendRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n, err := NewNotifier(Config{
		WebhookURL: srv.URL,
		Platform:   "slack",
		Enabled:    true,
	}, WithAllowPrivateIPs(true))
	require.NoError(t, err)

	multi := NewMultiNotifier(n)
	res := newTestResult()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			multi.Add(n)
			_ = multi.Len()
		}()
		go func() {
			defer wg.Done()
			_ = multi.Send(context.Background(), res)
		}()
	}
	wg.Wait()
	assert.Equal(t, 9, multi.Len())
}

func TestPolicyNotifier_DedupCooldownAndSeverityThreshold(t *testing.T) {
	var sentCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sentCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	inner, err := NewNotifier(Config{
		WebhookURL: srv.URL,
		Platform:   "slack",
		Enabled:    true,
	}, WithAllowPrivateIPs(true))
	require.NoError(t, err)

	now := time.Now()
	policy := NewPolicyNotifier(inner, PolicyConfig{
		MinSeverity:   "warning",
		DedupCooldown: 5 * time.Minute,
	})
	policy.nowFn = func() time.Time { return now }

	// Info alert suppressed by MinSeverity=warning.
	infoRes := newTestResult()
	infoRes.Alert.Severity = "info"
	infoRes.Alert.Fingerprint = "fp-info"
	require.NoError(t, policy.Send(context.Background(), infoRes))
	assert.Equal(t, int32(0), sentCount.Load())

	// First critical alert goes through.
	critRes := newTestResult()
	critRes.Alert.Severity = "critical"
	critRes.Alert.Fingerprint = "fp-crit"
	require.NoError(t, policy.Send(context.Background(), critRes))
	assert.Equal(t, int32(1), sentCount.Load())

	// Duplicate within 5m cooldown is suppressed.
	now = now.Add(2 * time.Minute)
	require.NoError(t, policy.Send(context.Background(), critRes))
	assert.Equal(t, int32(1), sentCount.Load())

	// After cooldown expires, alert sends again.
	now = now.Add(4 * time.Minute)
	require.NoError(t, policy.Send(context.Background(), critRes))
	assert.Equal(t, int32(2), sentCount.Load())
}
