package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudwego/eino/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/model"
)

func TestExamplesContract_JSONPayloadsDecodeCleanly(t *testing.T) {
	repoRoot := filepath.Join("..", "..")

	t.Run("sample-alertmanager-webhook.json decodes into AlertmanagerPayload and alerts", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "sample-alertmanager-webhook.json"))
		require.NoError(t, err)
		assert.NotContains(t, string(raw), ".internal", "example payload should use RFC 2606 *.example.com domains")

		payload, err := model.ParseAlertmanagerPayload(raw)
		require.NoError(t, err)
		require.NotEmpty(t, payload.Alerts)

		alerts, err := model.NewAlertFromAlertmanagerPayload(payload)
		require.NoError(t, err)
		require.Len(t, alerts, 1)
		assert.Equal(t, "HighMemoryUsage", alerts[0].AlertName)
		assert.Equal(t, "warning", alerts[0].Severity)
		assert.Equal(t, "production", alerts[0].Namespace)
		assert.Equal(t, "user-service-3a7f2b-k8m1q", alerts[0].Pod)
		assert.Equal(t, "worker-node-02", alerts[0].Node)
		assert.Equal(t, "https://wiki.example.com/runbooks/high-memory", alerts[0].RunbookURL)
		assert.False(t, alerts[0].StartsAt.IsZero())
	})

	t.Run("sample-alert.json decodes into model.Alert", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "sample-alert.json"))
		require.NoError(t, err)
		assert.NotContains(t, string(raw), ".internal", "example alert should use RFC 2606 *.example.com domains")

		var alert model.Alert
		require.NoError(t, json.Unmarshal(raw, &alert))
		assert.Equal(t, "HighMemoryUsage", alert.AlertName)
		assert.Equal(t, "warning", alert.Severity)
		assert.Equal(t, "production", alert.Namespace)
		assert.Equal(t, "user-service-3a7f2b-k8m1q", alert.Pod)
		assert.False(t, alert.StartsAt.IsZero())
	})

	t.Run("sample-batch.json decodes into non-empty []model.Alert", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "sample-batch.json"))
		require.NoError(t, err)
		assert.NotContains(t, string(raw), ".internal", "sample batch should use RFC 2606 *.example.com domains")

		var alerts []model.Alert
		require.NoError(t, json.Unmarshal(raw, &alerts))
		require.GreaterOrEqual(t, len(alerts), 2)
		for i, a := range alerts {
			assert.NotEmpty(t, a.AlertName, "alert[%d].alertname must not be empty", i)
			assert.NotEmpty(t, a.Severity, "alert[%d].severity must not be empty", i)
		}
	})
}

func TestExamplesContract_WebhookAndBatchEndpoints(t *testing.T) {
	repoRoot := filepath.Join("..", "..")

	mockModel := &serverMockChatModel{
		handlers: []func(context.Context, []*schema.Message) (*schema.Message, error){
			func(_ context.Context, _ []*schema.Message) (*schema.Message, error) {
				return schema.AssistantMessage(`{
					"severityAssessment": "warning - elevated memory pressure",
					"rootCauseHypothesis": "possible cache growth",
					"relatedMetrics": ["container_memory_working_set_bytes"],
					"suggestedActions": ["inspect heap profile"],
					"confidenceScore": 0.85
				}`, nil), nil
			},
		},
	}

	srvCfg := DefaultConfig()
	srvCfg.Auth = AuthConfig{Enabled: true, APIKey: "contract-api-key"}
	srvCfg.WebhookAuth = WebhookAuthConfig{Enabled: true, SharedSecret: "contract-webhook-secret"}

	srv, _ := newTestV2Server(t, mockModel, srvCfg)

	t.Run("POST /webhook/alertmanager accepts sample-alertmanager-webhook.json", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "sample-alertmanager-webhook.json"))
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "/webhook/alertmanager", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer contract-webhook-secret")
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		var body map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, float64(1), body["total"])
		assert.Equal(t, float64(1), body["analyzed"])
	})

	t.Run("POST /api/analyze/batch accepts sample-batch.json", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "sample-batch.json"))
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "/api/analyze/batch", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer contract-api-key")
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		var body map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, float64(5), body["total"])
		assert.GreaterOrEqual(t, body["analyzed"], float64(1))
	})
}
