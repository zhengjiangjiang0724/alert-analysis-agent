package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sre/alert-analysis-agent/internal/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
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
		name      string
		cfg       Config
		wantErr   bool
		wantType  string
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
	notifier := &FeishuNotifier{
		webhookURL: server.URL,
		timeout:    5 * time.Second,
		logger:     logger,
	}

	err := notifier.Send(context.Background(), newTestResult())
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
	notifier := &SlackNotifier{
		webhookURL: server.URL,
		timeout:    5 * time.Second,
		logger:     logger,
	}

	err := notifier.Send(context.Background(), newTestResult())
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
	notifier := &DingTalkNotifier{
		webhookURL: server.URL,
		timeout:    5 * time.Second,
		logger:     logger,
	}

	err := notifier.Send(context.Background(), newTestResult())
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
	n1 := &FeishuNotifier{webhookURL: server.URL, timeout: 5 * time.Second, logger: logger}
	n2 := &SlackNotifier{webhookURL: server.URL, timeout: 5 * time.Second, logger: logger}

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
	n1 := &FeishuNotifier{webhookURL: successServer.URL, timeout: 5 * time.Second, logger: logger}
	n2 := &SlackNotifier{webhookURL: failServer.URL, timeout: 5 * time.Second, logger: logger}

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
