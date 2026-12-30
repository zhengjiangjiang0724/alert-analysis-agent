package metrics

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/common/expfmt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMetrics_RecordAndServePrometheusExposition(t *testing.T) {
	RecordHTTPRequest(http.MethodPost, "/api/analyze/v2", http.StatusOK, 120*time.Millisecond)
	RecordHTTPRequest(http.MethodGet, "", http.StatusNotFound, 5*time.Millisecond)
	RecordAnalysis("v1", 250*time.Millisecond, nil)
	RecordAnalysis("v2_rag", 500*time.Millisecond, errors.New("upstream error"))
	RecordAggregation(10, 2)
	RecordAggregation(0, 0)
	RecordRAGRetrieval(3, nil)
	RecordRAGRetrieval(0, nil)
	RecordRAGRetrieval(0, errors.New("read failed"))
	RecordNotification("feishu", "sent")
	RecordNotification("", "failed")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotNil(t, Registry())

	var parser expfmt.TextParser
	families, err := parser.TextToMetricFamilies(bytes.NewReader(rec.Body.Bytes()))
	require.NoError(t, err)

	expectedFamilies := []string{
		"alert_agent_http_requests_total",
		"alert_agent_http_request_duration_seconds",
		"alert_agent_analysis_total",
		"alert_agent_analysis_duration_seconds",
		"alert_agent_analysis_errors_total",
		"alert_agent_aggregator_input_alerts_total",
		"alert_agent_aggregator_groups_total",
		"alert_agent_aggregator_reduction_ratio",
		"alert_agent_rag_retrievals_total",
		"alert_agent_rag_errors_total",
		"alert_agent_notifications_total",
	}
	for _, name := range expectedFamilies {
		assert.Contains(t, families, name, "missing metric family %s", name)
	}
}
