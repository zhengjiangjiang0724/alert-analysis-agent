package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// PrometheusConfig holds connection parameters injected into the Prometheus tool.
type PrometheusConfig struct {
	Address string
	Timeout time.Duration
}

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

// NewPrometheusQueryTool creates a Prometheus query tool using default/env configuration.
func NewPrometheusQueryTool() (tool.BaseTool, error) {
	return NewPrometheusQueryToolWithConfig(PrometheusConfig{})
}

// NewPrometheusQueryToolWithConfig creates a Prometheus query tool configured via
// explicit dependency injection.
func NewPrometheusQueryToolWithConfig(cfg PrometheusConfig) (tool.BaseTool, error) {
	promURL := strings.TrimRight(strings.TrimSpace(cfg.Address), "/")
	if promURL == "" {
		promURL = strings.TrimRight(strings.TrimSpace(os.Getenv("PROMETHEUS_URL")), "/")
	}
	if promURL == "" {
		promURL = "http://localhost:9090"
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	client := &http.Client{
		Timeout: timeout,
	}

	return utils.InferTool(
		"prometheus_query",
		"Execute a PromQL instant query against Prometheus and return the results as JSON. Use this to fetch metrics data for alert analysis.",
		func(ctx context.Context, input *prometheusQueryInput) (string, error) {
			return executePrometheusQuery(ctx, client, promURL, input)
		},
	)
}

func executePrometheusQuery(ctx context.Context, client *http.Client, promURL string, input *prometheusQueryInput) (string, error) {
	if input == nil || input.Query == "" {
		return "", fmt.Errorf("query parameter is required")
	}

	params := url.Values{}
	params.Set("query", input.Query)
	if input.Time != "" {
		params.Set("time", input.Time)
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
