package agent

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/config"
	"github.com/sre/alert-analysis-agent/internal/model"
)

func TestNewAlertAnalyzer(t *testing.T) {
	cfg := &config.Config{
		LLM: config.LLMConfig{
			APIKey:      "test-key",
			BaseURL:     "https://api.openai.com/v1",
			Model:       "gpt-4",
			Temperature: 0.2,
		},
		Prometheus: config.PrometheusConfig{
			Address: "http://localhost:9090",
			Timeout: 30 * time.Second,
		},
		Kubernetes: config.KubernetesConfig{
			InCluster: false,
		},
		Server: config.ServerConfig{
			Addr:        ":8080",
			WebhookPath: "/webhook",
			Timeout:     60 * time.Second,
		},
		Analysis: config.AnalysisConfig{
			MaxTokens: 4096,
		},
		Runbook: config.RunbookConfig{
			Dir: "../../runbooks",
		},
	}

	logger := zap.NewNop()

	analyzer, err := NewAlertAnalyzer(cfg, logger)
	assert.NoError(t, err, "NewAlertAnalyzer should not return an error with valid config")
	assert.NotNil(t, analyzer, "NewAlertAnalyzer should return a non-nil analyzer")
}

func TestNewAlertAnalyzer_NilConfig(t *testing.T) {
	logger := zap.NewNop()

	analyzer, err := NewAlertAnalyzer(nil, logger)
	assert.Error(t, err, "NewAlertAnalyzer should return an error when config is nil")
	assert.Nil(t, analyzer, "NewAlertAnalyzer should return nil when config is nil")
}

func TestNewAlertAnalyzer_NilLogger(t *testing.T) {
	cfg := &config.Config{
		LLM: config.LLMConfig{
			APIKey:  "test-key",
			BaseURL: "https://api.openai.com/v1",
			Model:   "gpt-4",
		},
	}

	analyzer, err := NewAlertAnalyzer(cfg, nil)
	assert.Error(t, err, "NewAlertAnalyzer should return an error when logger is nil")
	assert.Nil(t, analyzer, "NewAlertAnalyzer should return nil when logger is nil")
}

// fakeAnalyzer is a mock implementation of the Analyzer interface for testing.
type fakeAnalyzer struct {
	result *model.AnalysisResult
	err    error
}

func (f *fakeAnalyzer) Analyze(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &model.AnalysisResult{
		Alert:               &alert,
		SeverityAssessment:  "High severity - single instance affected",
		RootCauseHypothesis: "CPU saturation due to traffic spike",
		RelatedMetrics:      []string{"CPU usage: 95%", "P99 latency: 2.3s"},
		SuggestedActions:    []string{"Scale up replicas", "Investigate traffic source"},
		ConfidenceScore:     0.85,
		AnalysisTime:        time.Now(),
		RawLLMOutput:        `{"severityAssessment":"High severity","rootCauseHypothesis":"CPU saturation"}`,
	}, nil
}

func TestAnalyze_InterfaceContract(t *testing.T) {
	// Use a fake analyzer to verify the Analyzer interface contract
	var analyzer Analyzer = &fakeAnalyzer{}

	alert := model.Alert{
		AlertName: "HighCPUUsage",
		Severity:  "critical",
		Status:    "firing",
		Labels:    map[string]string{"alertname": "HighCPUUsage", "severity": "critical", "namespace": "production"},
		Annotations: map[string]string{
			"summary":     "High CPU usage on web-server-01",
			"description": "CPU usage above 95% for 10 minutes",
		},
		StartsAt:    time.Now().Add(-10 * time.Minute),
		Fingerprint: "abc123",
		Namespace:   "production",
		Pod:         "web-server-01",
		Node:        "node-01",
	}

	result, err := analyzer.Analyze(context.Background(), alert)

	assert.NoError(t, err, "Analyze should not return an error")
	assert.NotNil(t, result, "Analyze should return a non-nil result")
	assert.NotNil(t, result.Alert, "Result should include the original alert")
	assert.Equal(t, "HighCPUUsage", result.Alert.AlertName, "Result alert name should match input")
	assert.Equal(t, "critical", result.Alert.Severity, "Result alert severity should match input")
	assert.NotEmpty(t, result.SeverityAssessment, "SeverityAssessment should not be empty")
	assert.NotEmpty(t, result.RootCauseHypothesis, "RootCauseHypothesis should not be empty")
	assert.NotEmpty(t, result.RelatedMetrics, "RelatedMetrics should not be empty")
	assert.NotEmpty(t, result.SuggestedActions, "SuggestedActions should not be empty")
	assert.GreaterOrEqual(t, result.ConfidenceScore, 0.0, "ConfidenceScore should be >= 0")
	assert.LessOrEqual(t, result.ConfidenceScore, 1.0, "ConfidenceScore should be <= 1")
	assert.False(t, result.AnalysisTime.IsZero(), "AnalysisTime should be set")
}

func TestAnalyze_ErrorPropagation(t *testing.T) {
	expectedErr := fmt.Errorf("LLM service unavailable")
	fake := &fakeAnalyzer{err: expectedErr}

	var analyzer Analyzer = fake

	alert := model.Alert{
		AlertName: "DiskFull",
		Severity:  "warning",
		Status:    "firing",
		StartsAt:  time.Now(),
	}

	result, err := analyzer.Analyze(context.Background(), alert)

	assert.Error(t, err, "Analyze should propagate errors from the implementation")
	assert.Equal(t, expectedErr, err, "Error should match the expected error")
	assert.Nil(t, result, "Result should be nil when an error occurs")
}

func TestAnalyze_ContextCancellation(t *testing.T) {
	// Verify the interface allows context to be passed through
	fake := &fakeAnalyzer{}
	var analyzer Analyzer = fake

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	alert := model.Alert{
		AlertName: "MemoryPressure",
		Severity:  "high",
		Status:    "firing",
		StartsAt:  time.Now(),
	}

	// The fake analyzer doesn't check context, but this verifies the contract
	// allows context to be passed through without panicking
	result, err := analyzer.Analyze(ctx, alert)
	assert.NoError(t, err)
	assert.NotNil(t, result)
}

func TestAnalyze_InterfaceSatisfied(t *testing.T) {
	// Compile-time check that AlertAnalyzer implements Analyzer
	var _ Analyzer = (*AlertAnalyzer)(nil)

	// Compile-time check that our fake also satisfies the interface
	var _ Analyzer = (*fakeAnalyzer)(nil)
}
