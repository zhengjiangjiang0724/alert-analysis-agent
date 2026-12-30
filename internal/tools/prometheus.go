package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// DefaultMaxPrometheusResponseBytes caps Prometheus HTTP responses to prevent
// unbounded memory growth and LLM context window overflow.
const DefaultMaxPrometheusResponseBytes = 256 << 10 // 256 KiB

// PrometheusConfig holds connection and optional authentication parameters
// injected into the Prometheus tool.
type PrometheusConfig struct {
	Address           string
	Timeout           time.Duration
	BearerToken       string
	BasicAuthUser     string
	BasicAuthPassword string
	Headers           map[string]string
	MaxResponseBytes  int64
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
// explicit dependency injection with a reused pooled *http.Client and response cap.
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

	maxBytes := cfg.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxPrometheusResponseBytes
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}

	// Defensive copy of custom headers.
	headers := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		headers[k] = v
	}

	execCfg := PrometheusConfig{
		Address:           promURL,
		Timeout:           timeout,
		BearerToken:       cfg.BearerToken,
		BasicAuthUser:     cfg.BasicAuthUser,
		BasicAuthPassword: cfg.BasicAuthPassword,
		Headers:           headers,
		MaxResponseBytes:  maxBytes,
	}

	return utils.InferTool(
		"prometheus_query",
		"Execute a PromQL instant query against Prometheus and return the results as JSON. Use this to fetch metrics data for alert analysis.",
		func(ctx context.Context, input *prometheusQueryInput) (string, error) {
			return executePrometheusQuery(ctx, client, execCfg, input)
		},
	)
}

func executePrometheusQuery(ctx context.Context, client *http.Client, cfg PrometheusConfig, input *prometheusQueryInput) (string, error) {
	if input == nil || input.Query == "" {
		return "", fmt.Errorf("query parameter is required")
	}

	params := url.Values{}
	params.Set("query", input.Query)
	if input.Time != "" {
		params.Set("time", input.Time)
	}

	reqURL := fmt.Sprintf("%s/api/v1/query?%s", cfg.Address, params.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	if cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.BearerToken)
	} else if cfg.BasicAuthUser != "" {
		req.SetBasicAuth(cfg.BasicAuthUser, cfg.BasicAuthPassword)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("prometheus query failed: %w", err)
	}
	defer resp.Body.Close()

	maxBytes := cfg.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxPrometheusResponseBytes
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("failed to read response body: %w", err)
	}

	truncated := int64(len(body)) > maxBytes
	if truncated {
		body = truncateBytesUTF8Safe(body, int(maxBytes))
	}

	if resp.StatusCode != http.StatusOK {
		errText := string(body)
		if truncated {
			errText += fmt.Sprintf("\n...(truncated at %d bytes)", maxBytes)
		}
		return "", fmt.Errorf("prometheus returned status %d: %s", resp.StatusCode, errText)
	}

	if truncated {
		return fmt.Sprintf(
			"%s\n...(truncated: prometheus response exceeded %d bytes limit; narrow your PromQL query with stricter label selectors or aggregation)",
			string(body),
			maxBytes,
		), nil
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

// truncateBytesUTF8Safe slices b to at most maxBytes without splitting a
// multi-byte UTF-8 rune at the cut boundary.
func truncateBytesUTF8Safe(b []byte, maxBytes int) []byte {
	if maxBytes <= 0 {
		return nil
	}
	if len(b) <= maxBytes {
		return b
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return b[:cut]
}
