# Alert Analysis Agent — Go + Eino 告警分析智能体

> 基于 [Eino ADK](https://github.com/cloudwego/eino) 的 SRE 告警分析 Agent

## 项目结构

```
alert-analysis-agent/
├── cmd/alert-agent/main.go
├── config.example.yaml
├── Dockerfile
├── .golangci.yaml
├── go.mod
├── internal/agent/analyzer.go
├── internal/agent/analyzer_test.go
├── internal/config/config.go
├── internal/model/alert.go
├── internal/server/server.go
├── internal/tools/kubernetes.go
├── internal/tools/prometheus.go
├── internal/tools/runbook.go
├── Makefile
├── runbooks/HighCPUUsage.md
```

## CLI 入口 — `cmd/alert-agent/main.go`

(读取失败: 'content')

## Agent 核心（Eino ADK） — `internal/agent/analyzer.go`

(读取失败: 'content')

## 单元测试 — `internal/agent/analyzer_test.go`

```go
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

```

## 告警数据模型 — `internal/model/alert.go`

```go
package model

import (
	"encoding/json"
	"fmt"
	"time"
)

// Alert represents a single Prometheus/Alertmanager alert with parsed metadata.
type Alert struct {
	// Core identifiers
	AlertName    string            `json:"alertname"`
	Severity     string            `json:"severity"`
	Status       string            `json:"status"`
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
	StartsAt     time.Time         `json:"startsAt"`
	EndsAt       time.Time         `json:"endsAt"`
	Fingerprint  string            `json:"fingerprint"`
	GeneratorURL string            `json:"generatorURL"`

	// Parsed from annotations or labels for quick access
	RunbookURL string `json:"runbookURL,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	Pod        string `json:"pod,omitempty"`
	Node       string `json:"node,omitempty"`
}

// AlertGroup represents a group of related alerts from an Alertmanager webhook payload.
type AlertGroup struct {
	GroupKey string  `json:"groupKey"`
	Receiver string  `json:"receiver"`
	Alerts   []Alert `json:"alerts"`
}

// AnalysisResult holds the output of an AI-driven alert analysis.
type AnalysisResult struct {
	Alert              *Alert   `json:"alert"`
	SeverityAssessment string   `json:"severityAssessment"`
	RootCauseHypothesis string  `json:"rootCauseHypothesis"`
	RelatedMetrics     []string `json:"relatedMetrics"`
	SuggestedActions   []string `json:"suggestedActions"`
	ConfidenceScore    float64  `json:"confidenceScore"`
	AnalysisTime       time.Time `json:"analysisTime"`
	RawLLMOutput       string   `json:"rawLLMOutput"`
}

// ---------------------------------------------------------------------------
// Alertmanager webhook payload types (incoming JSON structure)
// ---------------------------------------------------------------------------

// AlertmanagerPayload represents the top-level JSON body from an Alertmanager webhook.
type AlertmanagerPayload struct {
	Version           string                 `json:"version"`
	GroupKey          string                 `json:"groupKey"`
	Truncated         int                    `json:"truncated"`
	Status            string                 `json:"status"`
	Receiver          string                 `json:"receiver"`
	GroupLabels       map[string]string      `json:"groupLabels"`
	CommonLabels      map[string]string      `json:"commonLabels"`
	CommonAnnotations map[string]string      `json:"commonAnnotations"`
	ExternalURL       string                 `json:"externalURL"`
	Alerts            []AlertmanagerAlert    `json:"alerts"`
}

// AlertmanagerAlert represents a single alert inside the Alertmanager webhook payload.
type AlertmanagerAlert struct {
	Status       string            `json:"status"`
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
	StartsAt     string            `json:"startsAt"`
	EndsAt       string            `json:"endsAt"`
	Fingerprint  string            `json:"fingerprint"`
	GeneratorURL string            `json:"generatorURL"`
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

// NewAlertFromAlertmanagerPayload converts a raw Alertmanager webhook payload
// into a slice of fully-populated Alert structs.
func NewAlertFromAlertmanagerPayload(payload *AlertmanagerPayload) ([]Alert, error) {
	if payload == nil {
		return nil, fmt.Errorf("payload is nil")
	}

	alerts := make([]Alert, 0, len(payload.Alerts))
	for i, raw := range payload.Alerts {
		alert, err := convertAlertmanagerAlert(raw)
		if err != nil {
			return nil, fmt.Errorf("error converting alert at index %d: %w", i, err)
		}
		alerts = append(alerts, alert)
	}
	return alerts, nil
}

// NewAlertGroupFromPayload converts a full Alertmanager webhook payload into an AlertGroup.
func NewAlertGroupFromPayload(payload *AlertmanagerPayload) (*AlertGroup, error) {
	if payload == nil {
		return nil, fmt.Errorf("payload is nil")
	}

	alerts, err := NewAlertFromAlertmanagerPayload(payload)
	if err != nil {
		return nil, err
	}

	return &AlertGroup{
		GroupKey: payload.GroupKey,
		Receiver: payload.Receiver,
		Alerts:   alerts,
	}, nil
}

// ParseAlertmanagerPayload deserializes raw JSON bytes into an AlertmanagerPayload.
func ParseAlertmanagerPayload(data []byte) (*AlertmanagerPayload, error) {
	var payload AlertmanagerPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("failed to unmarshal alertmanager payload: %w", err)
	}
	return &payload, nil
}

// ---------------------------------------------------------------------------
// Helper methods on Alert
// ---------------------------------------------------------------------------

// Duration returns the elapsed time since the alert started firing.
// If the alert is resolved (EndsAt is non-zero and in the past), it returns
// the total duration the alert was active.
func (a *Alert) Duration() time.Duration {
	if !a.EndsAt.IsZero() {
		return a.EndsAt.Sub(a.StartsAt)
	}
	return time.Since(a.StartsAt)
}

// IsResolved reports whether the alert has been resolved.
func (a *Alert) IsResolved() bool {
	return a.Status == "resolved" || (!a.EndsAt.IsZero() && a.EndsAt.Before(time.Now()))
}

// Summary returns a human-readable one-line summary of the alert.
func (a *Alert) Summary() string {
	summary := a.Annotations["summary"]
	if summary == "" {
		summary = a.Annotations["description"]
	}
	if summary == "" {
		summary = fmt.Sprintf("Alert %s (%s) on %s", a.AlertName, a.Severity, a.Namespace)
	}
	return summary
}

// Age returns how long ago the alert started firing.
func (a *Alert) Age() time.Duration {
	return time.Since(a.StartsAt)
}

// IsCritical reports whether the alert severity is critical.
func (a *Alert) IsCritical() bool {
	return a.Severity == "critical"
}

// HasRunbook reports whether a runbook URL is available.
func (a *Alert) HasRunbook() bool {
	return a.RunbookURL != ""
}

// ---------------------------------------------------------------------------
// Helper methods on AnalysisResult
// ---------------------------------------------------------------------------

// IsHighConfidence reports whether the analysis has a confidence score above 0.8.
func (ar *AnalysisResult) IsHighConfidence() bool {
	return ar.ConfidenceScore >= 0.8
}

// ActionCount returns the number of suggested remediation actions.
func (ar *AnalysisResult) ActionCount() int {
	return len(ar.SuggestedActions)
}

// ---------------------------------------------------------------------------
// Helper methods on AlertGroup
// ---------------------------------------------------------------------------

// FiringCount returns the number of currently firing alerts in the group.
func (ag *AlertGroup) FiringCount() int {
	count := 0
	for i := range ag.Alerts {
		if !ag.Alerts[i].IsResolved() {
			count++
		}
	}
	return count
}

// CriticalAlerts returns only the critical-severity alerts in the group.
func (ag *AlertGroup) CriticalAlerts() []Alert {
	var critical []Alert
	for _, alert := range ag.Alerts {
		if alert.IsCritical() {
			critical = append(critical, alert)
		}
	}
	return critical
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// convertAlertmanagerAlert transforms a raw AlertmanagerAlert into a model Alert.
func convertAlertmanagerAlert(raw AlertmanagerAlert) (Alert, error) {
	startsAt, err := parseTimestamp(raw.StartsAt)
	if err != nil {
		return Alert{}, fmt.Errorf("invalid startsAt %q: %w", raw.StartsAt, err)
	}

	endsAt, err := parseTimestamp(raw.EndsAt)
	if err != nil {
		return Alert{}, fmt.Errorf("invalid endsAt %q: %w", raw.EndsAt, err)
	}

	alert := Alert{
		AlertName:    raw.Labels["alertname"],
		Severity:     raw.Labels["severity"],
		Status:       raw.Status,
		Labels:       raw.Labels,
		Annotations:  raw.Annotations,
		StartsAt:     startsAt,
		EndsAt:       endsAt,
		Fingerprint:  raw.Fingerprint,
		GeneratorURL: raw.GeneratorURL,
	}

	// Extract common fields from labels/annotations for convenience
	alert.RunbookURL = extractFieldFromMaps(
		[]string{"runbook_url", "runbookURL", "runbook"},
		raw.Annotations, raw.Labels,
	)
	alert.Namespace = extractFieldFromMaps([]string{"namespace"}, raw.Labels)
	alert.Pod = extractFieldFromMaps([]string{"pod"}, raw.Labels)
	alert.Node = extractFieldFromMaps([]string{"node", "instance"}, raw.Labels)

	return alert, nil
}

// parseTimestamp parses a timestamp string. Supports RFC3339 and RFC3339Nano
// (the formats used by Alertmanager). Returns zero time for empty strings.
func parseTimestamp(s string) (time.Time, error) {
	if s == "" || s == "0001-01-01T00:00:00Z" {
		return time.Time{}, nil
	}

	// Try RFC3339Nano first (more precise), then RFC3339
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("unsupported timestamp format: %s", s)
}

// extractFieldFromMaps looks for the first matching key across the provided maps.
func extractFieldFromMaps(keys []string, maps ...map[string]string) string {
	for _, m := range maps {
		if m == nil {
			continue
		}
		for _, key := range keys {
			if val, ok := m[key]; ok && val != "" {
				return val
			}
		}
	}
	return ""
}

```

## Prometheus 查询 Tool — `internal/tools/prometheus.go`

```go
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// prometheusQueryInput defines the input parameters for Prometheus queries.
type prometheusQueryInput struct {
	Query string `json:"query" jsonschema_description:"The PromQL query string to execute"`
	Time  string `json:"time" jsonschema_description:"Evaluation timestamp in RFC3339 or Unix timestamp format. Leave empty for current time."`
}

// prometheusResponse represents the JSON response from Prometheus /api/v1/query.
type prometheusResponse struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string            `json:"resultType"`
		Result     []json.RawMessage `json:"result"`
	} `json:"data"`
	ErrorType string `json:"errorType,omitempty"`
	Error     string `json:"error,omitempty"`
}

// NewPrometheusQueryTool creates a tool that queries the Prometheus HTTP API.
func NewPrometheusQueryTool() (tool.BaseTool, error) {
	return utils.InferTool(
		"prometheus_query",
		"Execute a PromQL instant query against Prometheus and return the results as JSON. Use this to fetch metrics data for alert analysis.",
		prometheusQueryHandler,
	)
}

func prometheusQueryHandler(ctx context.Context, input *prometheusQueryInput) (string, error) {
	if input.Query == "" {
		return "", fmt.Errorf("query parameter is required")
	}

	promURL := os.Getenv("PROMETHEUS_URL")
	if promURL == "" {
		promURL = "http://localhost:9090"
	}

	params := url.Values{}
	params.Set("query", input.Query)
	if input.Time != "" {
		params.Set("time", input.Time)
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
	}

	reqURL := fmt.Sprintf("%s/api/v1/query?%s", promURL, params.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("prometheus query failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("prometheus returned status %d: %s", resp.StatusCode, string(body))
	}

	var promResp prometheusResponse
	if err := json.Unmarshal(body, &promResp); err != nil {
		return "", fmt.Errorf("failed to parse prometheus response: %w", err)
	}

	if promResp.Status == "error" {
		return "", fmt.Errorf("prometheus error (%s): %s", promResp.ErrorType, promResp.Error)
	}

	result, err := json.Marshal(promResp.Data)
	if err != nil {
		return "", fmt.Errorf("failed to marshal result: %w", err)
	}

	return string(result), nil
}

```

## K8s 状态查询 Tool — `internal/tools/kubernetes.go`

```go
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// kubernetesQueryInput defines the input parameters for Kubernetes status queries.
type kubernetesQueryInput struct {
	Namespace    string `json:"namespace" jsonschema_description:"Kubernetes namespace to query. Defaults to 'default' if empty."`
	PodName      string `json:"pod_name" jsonschema_description:"Name of the specific pod to inspect. Leave empty to list all pods in namespace."`
	ResourceType string `json:"resource_type" jsonschema_description:"Type of resource to query: pod, node, event, or deployment. Defaults to 'pod'."`
}

// kubernetesResult represents a simplified Kubernetes resource status.
type kubernetesResult struct {
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Namespace string            `json:"namespace,omitempty"`
	Phase     string            `json:"phase,omitempty"`
	Status    string            `json:"status,omitempty"`
	Events    []string          `json:"events,omitempty"`
	Resources map[string]string `json:"resources,omitempty"`
	Message   string            `json:"message,omitempty"`
}

// NewKubernetesQueryTool creates a tool that queries Kubernetes cluster status.
func NewKubernetesQueryTool() (tool.BaseTool, error) {
	return utils.InferTool(
		"kubernetes_status",
		"Query Kubernetes cluster status for pods, nodes, events, and deployments. Use this to investigate alert-related infrastructure issues.",
		kubernetesQueryHandler,
	)
}

func kubernetesQueryHandler(ctx context.Context, input *kubernetesQueryInput) (string, error) {
	namespace := input.Namespace
	if namespace == "" {
		namespace = "default"
	}

	resourceType := strings.ToLower(input.ResourceType)
	if resourceType == "" {
		resourceType = "pod"
	}

	// MVP implementation: returns mock data based on resource type.
	// In production, replace with client-go calls:
	//   clientset, err := kubernetes.NewForConfig(config)
	//   pods, err := clientset.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})

	var results []kubernetesResult

	switch resourceType {
	case "pod":
		results = queryPodStatus(ctx, namespace, input.PodName)
	case "node":
		results = queryNodeStatus(ctx)
	case "event":
		results = queryEvents(ctx, namespace, input.PodName)
	case "deployment":
		results = queryDeploymentStatus(ctx, namespace)
	default:
		return "", fmt.Errorf("unsupported resource type: %s (supported: pod, node, event, deployment)", resourceType)
	}

	output, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal kubernetes results: %w", err)
	}

	return string(output), nil
}

// queryPodStatus returns pod status information.
// TODO: Replace with actual client-go implementation.
func queryPodStatus(_ context.Context, namespace, podName string) []kubernetesResult {
	if podName != "" {
		return []kubernetesResult{
			{
				Kind:      "Pod",
				Name:      podName,
				Namespace: namespace,
				Phase:     "Running",
				Status:    "healthy",
				Resources: map[string]string{
					"cpu_requests":    "100m",
					"cpu_limits":      "500m",
					"memory_requests": "128Mi",
					"memory_limits":   "512Mi",
				},
				Events: []string{
					"Scheduled: Successfully assigned to node-1",
					"Pulled: Container image already present",
					"Started: Started container",
				},
				Message: "Pod is running normally. Replace with real client-go data.",
			},
		}
	}

	// List pods in namespace (mock)
	return []kubernetesResult{
		{
			Kind:      "Pod",
			Name:      "example-pod-1",
			Namespace: namespace,
			Phase:     "Running",
			Status:    "healthy",
			Message:   "Mock data: replace with client-go PodList",
		},
		{
			Kind:      "Pod",
			Name:      "example-pod-2",
			Namespace: namespace,
			Phase:     "Running",
			Status:    "healthy",
			Message:   "Mock data: replace with client-go PodList",
		},
	}
}

// queryNodeStatus returns node status information.
func queryNodeStatus(_ context.Context) []kubernetesResult {
	return []kubernetesResult{
		{
			Kind:   "Node",
			Name:   "node-1",
			Status: "Ready",
			Resources: map[string]string{
				"cpu_allocatable":    "4",
				"memory_allocatable": "16Gi",
				"pods_allocatable":   "110",
			},
			Message: "Mock data: replace with client-go NodeList",
		},
	}
}

// queryEvents returns events related to a namespace or pod.
func queryEvents(_ context.Context, namespace, podName string) []kubernetesResult {
	target := namespace
	if podName != "" {
		target = fmt.Sprintf("%s/%s", namespace, podName)
	}

	return []kubernetesResult{
		{
			Kind:      "Event",
			Name:      "events",
			Namespace: namespace,
			Events: []string{
				fmt.Sprintf("Normal Scheduled: Successfully assigned %s to node-1", target),
				fmt.Sprintf("Normal Pulled: Container image pulled for %s", target),
				fmt.Sprintf("Normal Started: Container started for %s", target),
			},
			Message: "Mock data: replace with client-go EventList",
		},
	}
}

// queryDeploymentStatus returns deployment status information.
func queryDeploymentStatus(_ context.Context, namespace string) []kubernetesResult {
	return []kubernetesResult{
		{
			Kind:      "Deployment",
			Name:      "example-deployment",
			Namespace: namespace,
			Status:    "Available",
			Resources: map[string]string{
				"replicas":          "3",
				"ready_replicas":    "3",
				"available_replicas": "3",
			},
			Message: "Mock data: replace with client-go DeploymentList",
		},
	}
}

```

## Runbook 查询 Tool — `internal/tools/runbook.go`

```go
package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// runbookLookupInput defines the input parameters for runbook lookup.
type runbookLookupInput struct {
	AlertName string `json:"alert_name" jsonschema_description:"The name of the alert to find a runbook for (e.g., HighMemoryUsage, PodCrashLooping)"`
}

// NewRunbookLookupTool creates a tool that searches for runbook documents.
func NewRunbookLookupTool() (tool.BaseTool, error) {
	return utils.InferTool(
		"runbook_lookup",
		"Search for an operational runbook matching a given alert name. Returns the runbook content with remediation steps.",
		runbookLookupHandler,
	)
}

func runbookLookupHandler(ctx context.Context, input *runbookLookupInput) (string, error) {
	if input.AlertName == "" {
		return "", fmt.Errorf("alert_name parameter is required")
	}

	runbookDir := os.Getenv("RUNBOOK_DIR")
	if runbookDir == "" {
		runbookDir = "./runbooks"
	}

	// Verify the runbook directory exists
	info, err := os.Stat(runbookDir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("runbook directory not found: %s", runbookDir)
	}

	// Search for matching markdown files
	alertLower := strings.ToLower(input.AlertName)
	var matches []string

	entries, err := os.ReadDir(runbookDir)
	if err != nil {
		return "", fmt.Errorf("failed to read runbook directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".md") {
			continue
		}

		// Match by filename: check if alert name appears in the filename
		nameLower := strings.ToLower(strings.TrimSuffix(name, filepath.Ext(name)))
		nameLower = strings.ReplaceAll(nameLower, "-", "")
		nameLower = strings.ReplaceAll(nameLower, "_", "")

		alertNormalized := strings.ReplaceAll(alertLower, "-", "")
		alertNormalized = strings.ReplaceAll(alertNormalized, "_", "")
		alertNormalized = strings.ReplaceAll(alertNormalized, " ", "")

		if strings.Contains(nameLower, alertNormalized) || strings.Contains(alertNormalized, nameLower) {
			matches = append(matches, filepath.Join(runbookDir, name))
		}
	}

	// If no exact filename match, search file contents
	if len(matches) == 0 {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".md") {
				continue
			}

			filePath := filepath.Join(runbookDir, entry.Name())
			content, err := os.ReadFile(filePath)
			if err != nil {
				continue
			}

			if strings.Contains(strings.ToLower(string(content)), alertLower) {
				matches = append(matches, filePath)
			}
		}
	}

	if len(matches) == 0 {
		return fmt.Sprintf("No runbook found for alert '%s'. Searched directory: %s. Available runbooks: %s",
			input.AlertName, runbookDir, listAvailableRunbooks(runbookDir)), nil
	}

	// Return the first matching runbook content
	content, err := os.ReadFile(matches[0])
	if err != nil {
		return "", fmt.Errorf("failed to read runbook file %s: %w", matches[0], err)
	}

	result := fmt.Sprintf("# Runbook: %s\n\n%s", filepath.Base(matches[0]), string(content))

	// If multiple matches, note them
	if len(matches) > 1 {
		otherNames := make([]string, 0, len(matches)-1)
		for _, m := range matches[1:] {
			otherNames = append(otherNames, filepath.Base(m))
		}
		result += fmt.Sprintf("\n\n---\nNote: %d additional matching runbook(s) found: %s",
			len(otherNames), strings.Join(otherNames, ", "))
	}

	return result, nil
}

// listAvailableRunbooks returns a comma-separated list of available runbook filenames.
func listAvailableRunbooks(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "(unable to list)"
	}

	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".md") {
			names = append(names, entry.Name())
		}
	}

	if len(names) == 0 {
		return "(no runbooks found)"
	}
	return strings.Join(names, ", ")
}

```

## HTTP Server — `internal/server/server.go`

```go
// Package server implements the HTTP API for the alert analysis agent.
// It exposes webhook ingestion, direct analysis, health, and metrics endpoints
// using the Gin framework with structured logging (zap), request tracing,
// timeout enforcement, and body-size limits.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/model"
)

// ---------------------------------------------------------------------------
// Analyzer interface – the contract the server requires from the agent layer.
// ---------------------------------------------------------------------------

// Analyzer performs AI-driven analysis of a single alert.
// Implementations live in the agent package; the server only depends on this
// interface so that testing and dependency injection remain straightforward.
type Analyzer interface {
	Analyze(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error)
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// Config holds tunable server parameters.
type Config struct {
	// Port the HTTP server listens on (e.g. "8080").
	Port string
	// ReadTimeout is the maximum duration for reading the entire request.
	ReadTimeout time.Duration
	// WriteTimeout is the maximum duration before timing out writes of the response.
	WriteTimeout time.Duration
	// ShutdownTimeout is the maximum time to wait for in-flight requests on shutdown.
	ShutdownTimeout time.Duration
	// MaxBodyBytes is the maximum allowed size of a request body in bytes.
	MaxBodyBytes int64
	// AnalysisTimeout is the per-request deadline passed to the Analyzer.
	AnalysisTimeout time.Duration
}

// DefaultConfig returns a Config populated with sensible production defaults.
func DefaultConfig() Config {
	return Config{
		Port:            "8080",
		ReadTimeout:     15 * time.Second,
		WriteTimeout:    60 * time.Second,
		ShutdownTimeout: 30 * time.Second,
		MaxBodyBytes:    5 * 1024 * 1024, // 5 MiB
		AnalysisTimeout: 45 * time.Second,
	}
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// Server is the HTTP application. Create one with New and start it with Run.
type Server struct {
	engine   *gin.Engine
	analyzer Analyzer
	logger   *zap.Logger
	config   Config
	httpSrv  *http.Server
}

// New constructs a fully-wired Server. The Analyzer and logger must be non-nil.
func New(analyzer Analyzer, logger *zap.Logger, cfg Config) *Server {
	if cfg.Port == "" {
		cfg = DefaultConfig()
	}

	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()

	s := &Server{
		engine:   engine,
		analyzer: analyzer,
		logger:   logger,
		config:   cfg,
	}

	// Global middleware (order matters).
	engine.Use(
		s.recoveryMiddleware(),
		s.requestIDMiddleware(),
		s.zapLoggerMiddleware(),
		s.bodySizeLimitMiddleware(),
	)

	// Routes.
	engine.POST("/webhook/alertmanager", s.handleAlertmanagerWebhook)
	engine.POST("/api/analyze", s.handleAnalyze)
	engine.GET("/health", s.handleHealth)
	engine.GET("/metrics", s.handleMetrics)

	return s
}

// Run starts the HTTP server and blocks until it is shut down.
// It returns only on error or after a graceful shutdown.
func (s *Server) Run() error {
	s.httpSrv = &http.Server{
		Addr:         ":" + s.config.Port,
		Handler:      s.engine,
		ReadTimeout:  s.config.ReadTimeout,
		WriteTimeout: s.config.WriteTimeout,
	}

	s.logger.Info("starting HTTP server", zap.String("addr", s.httpSrv.Addr))
	if err := s.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("server listen error: %w", err)
	}
	return nil
}

// Shutdown gracefully stops the server, waiting up to ShutdownTimeout for
// in-flight requests to complete.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpSrv == nil {
		return nil
	}
	s.logger.Info("shutting down HTTP server")
	ctx, cancel := context.WithTimeout(ctx, s.config.ShutdownTimeout)
	defer cancel()
	return s.httpSrv.Shutdown(ctx)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

// handleAlertmanagerWebhook processes an Alertmanager webhook POST.
// The payload may contain multiple alerts; each is analysed independently.
func (s *Server) handleAlertmanagerWebhook(c *gin.Context) {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		s.logger.Warn("failed to read request body",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "failed to read request body",
			"details":    err.Error(),
			"request_id": requestID(c),
		})
		return
	}

	payload, err := model.ParseAlertmanagerPayload(body)
	if err != nil {
		s.logger.Warn("invalid alertmanager payload",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid alertmanager payload",
			"details":    err.Error(),
			"request_id": requestID(c),
		})
		return
	}

	alerts, err := model.NewAlertFromAlertmanagerPayload(payload)
	if err != nil {
		s.logger.Warn("failed to convert alertmanager alerts",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "failed to convert alerts",
			"details":    err.Error(),
			"request_id": requestID(c),
		})
		return
	}

	s.logger.Info("received alertmanager webhook",
		zap.Int("alert_count", len(alerts)),
		zap.String("group_key", payload.GroupKey),
		zap.String("request_id", requestID(c)),
	)

	// Analyse each alert with a shared deadline.
	ctx, cancel := context.WithTimeout(c.Request.Context(), s.config.AnalysisTimeout)
	defer cancel()

	results := make([]*model.AnalysisResult, 0, len(alerts))
	var analysisErrors []string

	for i := range alerts {
		result, err := s.analyzer.Analyze(ctx, alerts[i])
		if err != nil {
			s.logger.Error("analysis failed",
				zap.String("alert", alerts[i].AlertName),
				zap.String("fingerprint", alerts[i].Fingerprint),
				zap.Error(err),
			)
			analysisErrors = append(analysisErrors, fmt.Sprintf("alert %q (fp=%s): %v",
				alerts[i].AlertName, alerts[i].Fingerprint, err))
			continue
		}
		results = append(results, result)
	}

	status := http.StatusOK
	if len(results) == 0 && len(analysisErrors) > 0 {
		status = http.StatusInternalServerError
	}

	c.JSON(status, gin.H{
		"results":    results,
		"errors":     analysisErrors,
		"total":      len(alerts),
		"analyzed":   len(results),
		"request_id": requestID(c),
	})
}

// handleAnalyze processes a direct single-alert analysis request.
func (s *Server) handleAnalyze(c *gin.Context) {
	var alert model.Alert
	if err := c.ShouldBindJSON(&alert); err != nil {
		s.logger.Warn("invalid alert JSON",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid alert JSON",
			"details":    err.Error(),
			"request_id": requestID(c),
		})
		return
	}

	if alert.AlertName == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "alertname is required",
			"request_id": requestID(c),
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), s.config.AnalysisTimeout)
	defer cancel()

	result, err := s.analyzer.Analyze(ctx, alert)
	if err != nil {
		s.logger.Error("analysis failed",
			zap.String("alert", alert.AlertName),
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":      "analysis failed",
			"details":    err.Error(),
			"request_id": requestID(c),
		})
		return
	}

	c.JSON(http.StatusOK, result)
}

// handleHealth responds with a simple liveness probe.
func (s *Server) handleHealth(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":    "ok",
		"timestamp": time.Now().UTC(),
	})
}

// handleMetrics is a placeholder for Prometheus metrics exposition.
// Replace with promhttp.Handler() once the prometheus client is wired in.
func (s *Server) handleMetrics(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"message": "metrics endpoint placeholder – integrate promhttp.Handler() for production use",
	})
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

const contextKeyRequestID = "X-Request-ID"

// requestID extracts the request ID stored in the gin context.
func requestID(c *gin.Context) string {
	v, _ := c.Get(contextKeyRequestID)
	s, _ := v.(string)
	return s
}

// requestIDMiddleware assigns a unique ID to every incoming request and
// propagates it in the X-Request-ID response header.
func (s *Server) requestIDMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.GetHeader("X-Request-ID")
		if id == "" {
			id = generateRequestID()
		}
		c.Set(contextKeyRequestID, id)
		c.Header("X-Request-ID", id)
		c.Next()
	}
}

// zapLoggerMiddleware logs every request with structured fields.
func (s *Server) zapLoggerMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path

		c.Next()

		latency := time.Since(start)
		status := c.Writer.Status()

		fields := []zap.Field{
			zap.Int("status", status),
			zap.String("method", c.Request.Method),
			zap.String("path", path),
			zap.String("query", c.Request.URL.RawQuery),
			zap.String("client_ip", c.ClientIP()),
			zap.Duration("latency", latency),
			zap.Int("body_size", c.Writer.Size()),
			zap.String("request_id", requestID(c)),
			zap.String("user_agent", c.Request.UserAgent()),
		}

		if len(c.Errors) > 0 {
			fields = append(fields, zap.String("errors", c.Errors.ByType(gin.ErrorTypePrivate).String()))
		}

		if status >= 500 {
			s.logger.Error("server error", fields...)
		} else if status >= 400 {
			s.logger.Warn("client error", fields...)
		} else {
			s.logger.Info("request", fields...)
		}
	}
}

// bodySizeLimitMiddleware rejects requests whose body exceeds MaxBodyBytes.
func (s *Server) bodySizeLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, s.config.MaxBodyBytes)
		c.Next()
	}
}

// recoveryMiddleware catches panics and returns a 500 with the request ID.
func (s *Server) recoveryMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if r := recover(); r != nil {
				s.logger.Error("panic recovered",
					zap.Any("panic", r),
					zap.String("request_id", requestID(c)),
					zap.String("path", c.Request.URL.Path),
				)
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
					"error":      "internal server error",
					"request_id": requestID(c),
				})
			}
		}()
		c.Next()
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// generateRequestID produces a random 16-byte hex-encoded request identifier
// using crypto/rand. It never returns an empty string; on the astronomically
// unlikely event that the CSPRNG fails it falls back to a timestamp-based ID.
func generateRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

```

## 配置管理 — `internal/config/config.go`

```go
package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config holds all configuration for the alert analysis agent.
type Config struct {
	LLM        LLMConfig        `mapstructure:"llm"`
	Prometheus PrometheusConfig `mapstructure:"prometheus"`
	Kubernetes KubernetesConfig `mapstructure:"kubernetes"`
	Server     ServerConfig     `mapstructure:"server"`
	Analysis   AnalysisConfig   `mapstructure:"analysis"`
	Runbook    RunbookConfig    `mapstructure:"runbook"`
}

// LLMConfig holds settings for the language model backend.
type LLMConfig struct {
	APIKey      string  `mapstructure:"api_key"`
	BaseURL     string  `mapstructure:"base_url"`
	Model       string  `mapstructure:"model"`
	Temperature float64 `mapstructure:"temperature"`
}

// PrometheusConfig holds Prometheus connection settings.
type PrometheusConfig struct {
	Address string        `mapstructure:"address"`
	Timeout time.Duration `mapstructure:"timeout"`
}

// KubernetesConfig holds Kubernetes client settings.
type KubernetesConfig struct {
	Kubeconfig string `mapstructure:"kubeconfig"`
	InCluster  bool   `mapstructure:"in_cluster"`
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Addr        string        `mapstructure:"addr"`
	WebhookPath string        `mapstructure:"webhook_path"`
	Timeout     time.Duration `mapstructure:"timeout"`
}

// AnalysisConfig holds analysis-related settings.
type AnalysisConfig struct {
	MaxTokens      int    `mapstructure:"max_tokens"`
	SystemPrompt   string `mapstructure:"system_prompt"`
}

// RunbookConfig holds runbook directory settings.
type RunbookConfig struct {
	Dir string `mapstructure:"dir"`
}

// setDefaults configures default values for all config keys.
func setDefaults() {
	// LLM defaults
	viper.SetDefault("llm.api_key", "")
	viper.SetDefault("llm.base_url", "https://api.openai.com/v1")
	viper.SetDefault("llm.model", "gpt-4")
	viper.SetDefault("llm.temperature", 0.3)

	// Prometheus defaults
	viper.SetDefault("prometheus.address", "http://localhost:9090")
	viper.SetDefault("prometheus.timeout", 30*time.Second)

	// Kubernetes defaults
	viper.SetDefault("kubernetes.kubeconfig", "")
	viper.SetDefault("kubernetes.in_cluster", false)

	// Server defaults
	viper.SetDefault("server.addr", ":8080")
	viper.SetDefault("server.webhook_path", "/webhook")
	viper.SetDefault("server.timeout", 60*time.Second)

	// Analysis defaults
	viper.SetDefault("analysis.max_tokens", 4096)
	viper.SetDefault("analysis.system_prompt", "You are an SRE alert analysis agent. Analyze the alert, correlate with runbooks, and provide actionable remediation steps.")

	// Runbook defaults
	viper.SetDefault("runbook.dir", "./runbooks")
}

// setupEnvOverride enables environment variable overrides with the ALERT_AGENT_ prefix.
// Nested keys are separated by underscores (e.g., ALERT_AGENT_LLM_API_KEY).
func setupEnvOverride() {
	viper.SetEnvPrefix("ALERT_AGENT")
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	viper.AutomaticEnv()
}

// Load reads configuration from the YAML file at the given path,
// applies defaults, and merges environment variable overrides.
func Load(path string) (*Config, error) {
	setDefaults()
	setupEnvOverride()

	if path != "" {
		viper.SetConfigFile(path)
		viper.SetConfigType("yaml")

		if err := viper.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("reading config file %s: %w", path, err)
		}
	}

	var cfg Config
	if err := viper.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshalling config: %w", err)
	}

	return &cfg, nil
}

```

## 构建脚本 — `Makefile`

(读取失败: 'content')

## 容器构建 — `Dockerfile`

(读取失败: 'content')

## Lint 配置 — `.golangci.yaml`

```yaml
# golangci-lint configuration for Go 1.22+
# https://golangci-lint.run/usage/configuration/

run:
  timeout: 5m
  go: "1.22"

linters:
  enable:
    - errcheck
    - gosimple
    - govet
    - ineffassign
    - staticcheck
    - unused
    - gocyclo
    - gofmt
    - goimports
    - misspell
    - revive

linters-settings:
  gocyclo:
    # Minimal code complexity to report (default 30, recommended 10-20)
    min-complexity: 15

  goimports:
    # Put imports beginning with prefix after 3rd-party packages
    local-prefixes: "github.com/yourorg/alert-analysis-agent"

  misspell:
    # Correct spellings for locale preferences
    locale: US

  revive:
    confidence: 0.8
    rules:
      - name: exported
        arguments:
          - disableStutteringCheck
      - name: blank-imports
      - name: context-as-argument
      - name: context-keys-type
      - name: dot-imports
      - name: error-return
      - name: error-strings
      - name: error-naming
      - name: if-return
      - name: increment-decrement
      - name: var-naming
      - name: var-declaration
      - name: package-comments
      - name: range
      - name: receiver-naming
      - name: time-naming
      - name: unexported-return
      - name: indent-error-flow
      - name: errorf
      - name: empty-block
      - name: superfluous-else
      - name: unreachable-code
      - name: redefines-builtin-id

  govet:
    enable-all: true
    disable:
      - fieldalignment  # too strict for most use cases

issues:
  # Maximum issues count per linter (0 = unlimited)
  max-issues-per-linter: 0
  # Maximum count of issues with the same text
  max-same-issues: 0

  exclude-rules:
    # Exclude some linters from running on tests files
    - path: _test\.go
      linters:
        - gocyclo
        - errcheck
        - revive

    # Exclude known false positives
    - text: "G104:"
      linters:
        - gosec

```

## 配置示例 — `config.example.yaml`

```yaml
# Alert Analysis Agent - Example Configuration
# Copy this file to config.yaml and update with your values.

# Server configuration
server:
  host: "0.0.0.0"
  port: 8080
  read_timeout: "30s"
  write_timeout: "30s"
  shutdown_timeout: "10s"

# Logging configuration
logging:
  level: "info"          # debug, info, warn, error
  format: "json"         # json or text
  output: "stdout"       # stdout, stderr, or file path
  file_path: ""          # path when output is a file

# LLM provider configuration (used for alert analysis)
llm:
  provider: "openai"          # openai, anthropic, local
  model: "gpt-4"
  api_key: "sk-you...here"
  api_base_url: ""            # override for local/custom endpoints
  max_tokens: 4096
  temperature: 0.2
  timeout: "60s"

# Alert source configuration
alerts:
  # Webhook endpoint for receiving alerts
  webhook:
    enabled: true
    path: "/webhook/alerts"
    # Shared secret for webhook signature verification (leave empty to disable)
    shared_secret: "your-webhook-secret"

  # Polling-based alert sources
  sources:
    - name: "prometheus"
      type: "prometheus"
      url: "http://prometheus:9090"
      poll_interval: "30s"
      # Optional basic auth
      username: ""
      password: ""

    - name: "pagerduty"
      type: "pagerduty"
      api_token: "your-pagerduty-api-token"
      poll_interval: "60s"

# Runbook configuration
runbooks:
  # Directory containing runbook markdown files
  directory: "./runbooks"
  # Enable auto-loading runbooks into analysis context
  auto_load: true

# Analysis pipeline configuration
analysis:
  # Maximum concurrent analyses
  max_concurrency: 10
  # Timeout per analysis
  timeout: "120s"
  # Enable caching of analysis results
  cache_enabled: true
  cache_ttl: "5m"

# Storage / persistence
storage:
  type: "sqlite"          # sqlite, postgres, memory
  # SQLite-specific
  sqlite_path: "./data/alert-agent.db"
  # PostgreSQL-specific (used when type is postgres)
  postgres_dsn: "postgres://user:***@localhost:5432/alertagent?sslmode=disable"

# Notification outputs (where to send analysis results)
notifications:
  - name: "slack"
    type: "slack"
    webhook_url: "YOUR_SLACK_WEBHOOK_URL"
    channel: "#alerts-analysis"
    enabled: true

  - name: "pagerduty"
    type: "pagerduty"
    integration_key: "your-pagerduty-integration-key"
    severity: "critical"
    enabled: false

  - name: "webhook"
    type: "webhook"
    url: "https://your-service.example.com/api/analysis-results"
    headers:
      Authorization: "Bearer your-token-here"
    enabled: false

# Metrics / observability
metrics:
  enabled: true
  path: "/metrics"

# Health check
health:
  path: "/health"

```

## Go 模块定义 — `go.mod`

(读取失败: 'content')

