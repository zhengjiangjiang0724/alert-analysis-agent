package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	einomodel "github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/agent"
	"github.com/sre/alert-analysis-agent/internal/aggregator"
	"github.com/sre/alert-analysis-agent/internal/config"
	"github.com/sre/alert-analysis-agent/internal/model"
	"github.com/sre/alert-analysis-agent/internal/session"
)

// serverMockChatModel implements einomodel.ToolCallingChatModel for real server+agent integration tests.
type serverMockChatModel struct {
	mu       sync.Mutex
	calls    int
	handlers []func(ctx context.Context, input []*schema.Message) (*schema.Message, error)
}

func (m *serverMockChatModel) Generate(ctx context.Context, input []*schema.Message, _ ...einomodel.Option) (*schema.Message, error) {
	m.mu.Lock()
	idx := m.calls
	m.calls++
	var fn func(context.Context, []*schema.Message) (*schema.Message, error)
	if idx < len(m.handlers) {
		fn = m.handlers[idx]
	} else if len(m.handlers) > 0 {
		fn = m.handlers[len(m.handlers)-1]
	}
	m.mu.Unlock()
	if fn == nil {
		return nil, errors.New("no mock handler configured")
	}
	return fn(ctx, input)
}

func (m *serverMockChatModel) Stream(_ context.Context, _ []*schema.Message, _ ...einomodel.Option) (*schema.StreamReader[*schema.Message], error) {
	return nil, errors.New("not implemented")
}

func (m *serverMockChatModel) WithTools(_ []*schema.ToolInfo) (einomodel.ToolCallingChatModel, error) {
	return m, nil
}

func newTestV2Server(t *testing.T, mockModel *serverMockChatModel, serverCfg Config) (*Server, session.Store) {
	t.Helper()

	cfg := &config.Config{
		LLM: config.LLMConfig{
			APIKey:      "sk-test-placeholder",
			BaseURL:     "https://api.openai.com/v1",
			Model:       "gpt-4",
			Temperature: 0.2,
			Timeout:     10 * time.Second,
		},
		Server: config.ServerConfig{
			Addr:        ":8080",
			WebhookPath: "/webhook/alertmanager",
			Timeout:     10 * time.Second,
		},
		Analysis: config.AnalysisConfig{
			MaxTokens: 1024,
		},
	}

	store, err := session.NewFileStore(t.TempDir())
	require.NoError(t, err)

	v2cfg := agent.V2Config{
		EnableSession: true,
		SessionStore:  store,
	}

	v2Analyzer, err := agent.NewV2AnalyzerWithModel(cfg, zap.NewNop(), v2cfg, mockModel, []tool.BaseTool{})
	require.NoError(t, err)

	srv := NewV2(v2Analyzer, v2Analyzer, store, zap.NewNop(), serverCfg)
	return srv, store
}

func TestServer_ChatAndSessionsEndToEndFlow(t *testing.T) {
	mockModel := &serverMockChatModel{
		handlers: []func(context.Context, []*schema.Message) (*schema.Message, error){
			func(_ context.Context, input []*schema.Message) (*schema.Message, error) {
				assert.Len(t, input, 2)
				return schema.AssistantMessage("Initial diagnosis: high GC pause time.", nil), nil
			},
			func(_ context.Context, input []*schema.Message) (*schema.Message, error) {
				// Must receive conversation history from turn 1.
				require.Len(t, input, 4)
				assert.Contains(t, input[2].Content, "high GC pause time")
				return schema.AssistantMessage("Recommended next step: capture a heap profile via pprof.", nil), nil
			},
		},
	}

	srvCfg := DefaultConfig()
	srvCfg.Auth = AuthConfig{Enabled: true, APIKey: "test-api-key-123"}
	srv, _ := newTestV2Server(t, mockModel, srvCfg)

	// Step 1: POST /api/chat creates a new session bound to alert-e2e.
	req1 := httptest.NewRequest(http.MethodPost, "/api/chat", bytes.NewBufferString(`{"alert_id":"alert-e2e","message":"Why is latency spiking?"}`))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Authorization", "Bearer test-api-key-123")
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, req1)

	require.Equal(t, http.StatusOK, rec1.Code, rec1.Body.String())
	var body1 map[string]any
	require.NoError(t, json.Unmarshal(rec1.Body.Bytes(), &body1))
	sessionID, ok := body1["session_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, sessionID)
	assert.Equal(t, "Initial diagnosis: high GC pause time.", body1["reply"])

	// Step 2: POST /api/chat/:session_id continues the session.
	req2 := httptest.NewRequest(http.MethodPost, "/api/chat/"+sessionID, bytes.NewBufferString(`{"message":"What should I check next?"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-API-Key", "test-api-key-123")
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)

	require.Equal(t, http.StatusOK, rec2.Code, rec2.Body.String())
	var body2 map[string]any
	require.NoError(t, json.Unmarshal(rec2.Body.Bytes(), &body2))
	assert.Equal(t, sessionID, body2["session_id"])
	assert.Equal(t, "Recommended next step: capture a heap profile via pprof.", body2["reply"])

	// Step 3: GET /api/sessions/:alert_id lists the session from the shared FileStore.
	req3 := httptest.NewRequest(http.MethodGet, "/api/sessions/alert-e2e", nil)
	req3.Header.Set("Authorization", "Bearer test-api-key-123")
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, req3)

	require.Equal(t, http.StatusOK, rec3.Code, rec3.Body.String())
	var body3 struct {
		AlertID  string            `json:"alert_id"`
		Count    int               `json:"count"`
		Sessions []session.Session `json:"sessions"`
	}
	require.NoError(t, json.Unmarshal(rec3.Body.Bytes(), &body3))
	assert.Equal(t, "alert-e2e", body3.AlertID)
	assert.Equal(t, 1, body3.Count)
	require.Len(t, body3.Sessions, 1)
	assert.Equal(t, sessionID, body3.Sessions[0].ID)
	assert.Len(t, body3.Sessions[0].Messages, 4)
}

func TestServer_APIAuthMiddleware(t *testing.T) {
	mockModel := &serverMockChatModel{
		handlers: []func(context.Context, []*schema.Message) (*schema.Message, error){
			func(_ context.Context, _ []*schema.Message) (*schema.Message, error) {
				return schema.AssistantMessage(`{"severityAssessment":"low","rootCauseHypothesis":"test","relatedMetrics":[],"suggestedActions":[],"confidenceScore":0.8}`, nil), nil
			},
		},
	}

	srvCfg := DefaultConfig()
	srvCfg.Auth = AuthConfig{Enabled: true, APIKey: "secret-api-token"}
	srv, _ := newTestV2Server(t, mockModel, srvCfg)

	t.Run("health remains unauthenticated", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("missing key returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewBufferString(`{"alertname":"TestAlert"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("wrong key returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewBufferString(`{"alertname":"TestAlert"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer wrong-token")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("valid Bearer key returns 200", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewBufferString(`{"alertname":"TestAlert"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer secret-api-token")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("valid X-API-Key returns 200", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewBufferString(`{"alertname":"TestAlert"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", "secret-api-token")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("auth enabled with empty secret fails closed", func(t *testing.T) {
		badCfg := DefaultConfig()
		badCfg.Auth = AuthConfig{Enabled: true, APIKey: ""}
		badSrv, _ := newTestV2Server(t, mockModel, badCfg)

		req := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewBufferString(`{"alertname":"TestAlert"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		badSrv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
}

func TestServer_WebhookSignatureVerification(t *testing.T) {
	mockModel := &serverMockChatModel{
		handlers: []func(context.Context, []*schema.Message) (*schema.Message, error){
			func(_ context.Context, _ []*schema.Message) (*schema.Message, error) {
				return schema.AssistantMessage(`{"severityAssessment":"high","rootCauseHypothesis":"disk full","relatedMetrics":[],"suggestedActions":["clean logs"],"confidenceScore":0.9}`, nil), nil
			},
		},
	}

	const webhookSecret = "webhook-test-secret"
	srvCfg := DefaultConfig()
	srvCfg.WebhookAuth = WebhookAuthConfig{Enabled: true, SharedSecret: webhookSecret}
	srv, _ := newTestV2Server(t, mockModel, srvCfg)

	payload := []byte(`{"version":"4","groupKey":"g1","status":"firing","alerts":[{"status":"firing","labels":{"alertname":"DiskFull","severity":"critical"},"startsAt":"2026-01-01T00:00:00Z"}]}`)

	sign := func(body []byte, secret string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	t.Run("missing signature returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/webhook/alertmanager", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("invalid HMAC signature returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/webhook/alertmanager", bytes.NewReader(payload))
		req.Header.Set("X-Signature-256", sign(payload, "wrong-secret"))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("valid HMAC-SHA256 signature returns 200", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/webhook/alertmanager", bytes.NewReader(payload))
		req.Header.Set("X-Signature-256", sign(payload, webhookSecret))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	t.Run("valid Bearer shared secret returns 200", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/webhook/alertmanager", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+webhookSecret)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	t.Run("enabled with empty secret fails closed", func(t *testing.T) {
		badCfg := DefaultConfig()
		badCfg.WebhookAuth = WebhookAuthConfig{Enabled: true, SharedSecret: ""}
		badSrv, _ := newTestV2Server(t, mockModel, badCfg)

		req := httptest.NewRequest(http.MethodPost, "/webhook/alertmanager", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		badSrv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
}

func TestServer_ChatRejectsInvalidAndTraversalSessionIDs(t *testing.T) {
	mockModel := &serverMockChatModel{
		handlers: []func(context.Context, []*schema.Message) (*schema.Message, error){
			func(_ context.Context, _ []*schema.Message) (*schema.Message, error) {
				return schema.AssistantMessage("should not be called", nil), nil
			},
		},
	}

	srvCfg := DefaultConfig()
	srvCfg.Auth = AuthConfig{Enabled: false}
	srv, _ := newTestV2Server(t, mockModel, srvCfg)

	badPaths := []string{
		"/api/chat/..%2Ffoo",
		"/api/chat/..%5Cfoo",
		"/api/chat/foo..bar",
		"/api/chat/bad.id",
		"/api/chat/a%2Fb",
	}

	for _, p := range badPaths {
		t.Run(p, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, p, bytes.NewBufferString(`{"message":"hello"}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			assert.Equal(t, http.StatusBadRequest, rec.Code, "path %s should return 400, got body %s", p, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "invalid session_id")
		})
	}
}

type failingV2Analyzer struct {
	err error
}

func (f *failingV2Analyzer) Analyze(_ context.Context, _ model.Alert) (*model.AnalysisResult, error) {
	return nil, f.err
}

func (f *failingV2Analyzer) AnalyzeWithRAG(_ context.Context, _ model.Alert) (*model.AnalysisResult, error) {
	return nil, f.err
}

func (f *failingV2Analyzer) Chat(_ context.Context, _ string, _ string) (*model.ChatResponse, error) {
	return nil, f.err
}

func (f *failingV2Analyzer) AnalyzeBatch(_ context.Context, _ []model.Alert) ([]model.AnalysisResult, []aggregator.AlertGroup, error) {
	return nil, nil, f.err
}

func (f *failingV2Analyzer) Notify(_ context.Context, _ *model.AnalysisResult) error {
	return nil
}

func TestServer_SanitizesInternalErrorDetailsOnHTTP500(t *testing.T) {
	const sensitiveLeak = "postgres://admin:supersecret@10.0.1.99:5432/prod"
	failing := &failingV2Analyzer{err: errors.New("connection refused to " + sensitiveLeak)}

	srvCfg := DefaultConfig()
	srvCfg.Auth = AuthConfig{Enabled: false}
	srvCfg.WebhookAuth = WebhookAuthConfig{Enabled: false}
	srv := NewV2(failing, failing, nil, zap.NewNop(), srvCfg)

	tests := []struct {
		name string
		path string
		body string
	}{
		{
			name: "analyze",
			path: "/api/analyze",
			body: `{"alertname":"CPUHigh"}`,
		},
		{
			name: "analyze v2",
			path: "/api/analyze/v2",
			body: `{"alertname":"CPUHigh"}`,
		},
		{
			name: "analyze batch",
			path: "/api/analyze/batch",
			body: `[{"alertname":"CPUHigh"}]`,
		},
		{
			name: "chat",
			path: "/api/chat",
			body: `{"message":"check status"}`,
		},
		{
			name: "webhook",
			path: "/webhook/alertmanager",
			body: `{"version":"4","status":"firing","alerts":[{"status":"firing","labels":{"alertname":"CPUHigh"},"startsAt":"2026-01-01T00:00:00Z"}]}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			respBody := rec.Body.String()
			assert.NotContains(t, respBody, sensitiveLeak, "internal error details must never be leaked to HTTP callers")
			assert.NotContains(t, respBody, `"details"`, "500 response must not include raw details field")
			assert.Contains(t, respBody, `"request_id"`, "500 response must include request_id for log correlation")
		})
	}
}
