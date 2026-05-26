// Package notifier provides multi-platform notification delivery for alert analysis results.
// Supported platforms: Feishu/Lark, Slack, DingTalk.
package notifier

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sre/alert-analysis-agent/internal/model"
	"go.uber.org/zap"
)

// Notifier defines the interface for sending analysis results to external platforms.
type Notifier interface {
	Send(ctx context.Context, result *model.AnalysisResult) error
}

// Config holds configuration for a single notifier instance.
type Config struct {
	// WebhookURL is the platform-specific webhook endpoint.
	WebhookURL string `json:"webhookURL" mapstructure:"webhookURL"`
	// Platform specifies the target platform: "feishu", "slack", or "dingtalk".
	Platform string `json:"platform" mapstructure:"platform"`
	// Enabled controls whether this notifier is active.
	Enabled bool `json:"enabled" mapstructure:"enabled"`
	// Timeout is the maximum duration for a single send attempt.
	Timeout time.Duration `json:"timeout" mapstructure:"timeout"`
}

// DefaultTimeout is the default HTTP request timeout for webhook calls.
const DefaultTimeout = 10 * time.Second

// maxRetries is the number of retry attempts for transient failures.
const maxRetries = 3

// NewNotifier creates a Notifier implementation based on the given configuration.
// It validates the webhook URL and returns the appropriate platform notifier.
func NewNotifier(cfg Config) (Notifier, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("notifier is disabled")
	}

	if cfg.Platform == "" {
		return nil, fmt.Errorf("platform must be specified")
	}

	if err := validateWebhookURL(cfg.WebhookURL); err != nil {
		return nil, fmt.Errorf("invalid webhook URL: %w", err)
	}

	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}

	logger, _ := zap.NewProduction()
	if logger == nil {
		logger = zap.NewNop()
	}

	switch strings.ToLower(cfg.Platform) {
	case "feishu", "lark":
		return &FeishuNotifier{
			webhookURL: cfg.WebhookURL,
			timeout:    cfg.Timeout,
			logger:     logger,
		}, nil
	case "slack":
		return &SlackNotifier{
			webhookURL: cfg.WebhookURL,
			timeout:    cfg.Timeout,
			logger:     logger,
		}, nil
	case "dingtalk":
		return &DingTalkNotifier{
			webhookURL: cfg.WebhookURL,
			timeout:    cfg.Timeout,
			logger:     logger,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported platform: %s (supported: feishu, slack, dingtalk)", cfg.Platform)
	}
}

// validateWebhookURL checks that the webhook URL is well-formed and uses HTTP(S).
func validateWebhookURL(rawURL string) error {
	if rawURL == "" {
		return fmt.Errorf("webhook URL is empty")
	}

	u, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return fmt.Errorf("malformed URL: %w", err)
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("URL scheme must be http or https, got %q", u.Scheme)
	}

	if u.Host == "" {
		return fmt.Errorf("URL must have a host")
	}

	return nil
}

// FormatAnalysisResult produces a plain text summary of an analysis result.
func FormatAnalysisResult(result *model.AnalysisResult) string {
	if result == nil {
		return "No analysis result available."
	}

	var b strings.Builder

	if result.Alert != nil {
		b.WriteString(fmt.Sprintf("Alert: %s (Severity: %s)\n", result.Alert.AlertName, result.Alert.Severity))
		b.WriteString(fmt.Sprintf("  Namespace: %s\n", result.Alert.Namespace))
		b.WriteString(fmt.Sprintf("  Pod: %s\n", result.Alert.Pod))
		b.WriteString(fmt.Sprintf("  Node: %s\n", result.Alert.Node))
		b.WriteString(fmt.Sprintf("  Duration: %s\n", result.Alert.Duration().Round(time.Second)))
	}

	b.WriteString(fmt.Sprintf("\nSeverity Assessment: %s\n", result.SeverityAssessment))
	b.WriteString(fmt.Sprintf("Root Cause Hypothesis: %s\n", result.RootCauseHypothesis))

	if len(result.RelatedMetrics) > 0 {
		b.WriteString("\nRelated Metrics:\n")
		for _, m := range result.RelatedMetrics {
			b.WriteString(fmt.Sprintf("  - %s\n", m))
		}
	}

	if len(result.SuggestedActions) > 0 {
		b.WriteString("\nSuggested Actions:\n")
		for i, action := range result.SuggestedActions {
			b.WriteString(fmt.Sprintf("  %d. %s\n", i+1, action))
		}
	}

	b.WriteString(fmt.Sprintf("\nConfidence Score: %.0f%%\n", result.ConfidenceScore*100))
	b.WriteString(fmt.Sprintf("Analysis Time: %s\n", result.AnalysisTime.Format(time.RFC3339)))

	return b.String()
}

// sendWithRetry performs an HTTP POST with retry logic and exponential backoff.
// It retries up to maxRetries times on 5xx errors or network failures.
func sendWithRetry(ctx context.Context, client *http.Client, req *http.Request, logger *zap.Logger) error {
	var lastErr error

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			// Exponential backoff: 1s, 2s, 4s
			backoff := time.Duration(math.Pow(2, float64(attempt-1))) * time.Second
			logger.Debug("retrying notification send",
				zap.Int("attempt", attempt),
				zap.Duration("backoff", backoff),
			)

			select {
			case <-ctx.Done():
				return fmt.Errorf("context cancelled during retry backoff: %w", ctx.Err())
			case <-time.After(backoff):
			}
		}

		// Clone the request body for retry (it gets consumed on each attempt)
		var bodyBytes []byte
		if req.GetBody != nil {
			bodyReader, err := req.GetBody()
			if err != nil {
				return fmt.Errorf("failed to get request body for retry: %w", err)
			}
			buf := new(bytes.Buffer)
			buf.ReadFrom(bodyReader)
			bodyBytes = buf.Bytes()
			bodyReader.Close()
			req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("HTTP request failed: %w", err)
			logger.Warn("notification send failed",
				zap.Int("attempt", attempt+1),
				zap.Error(lastErr),
			)
			continue
		}

		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if attempt > 0 {
				logger.Info("notification send succeeded after retry",
					zap.Int("attempts", attempt+1),
					zap.Int("statusCode", resp.StatusCode),
				)
			}
			return nil
		}

		// Retry on server errors (5xx) or rate limiting (429)
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			lastErr = fmt.Errorf("server returned status %d", resp.StatusCode)
			logger.Warn("notification send got retryable status",
				zap.Int("attempt", attempt+1),
				zap.Int("statusCode", resp.StatusCode),
			)
			continue
		}

		// Non-retryable client error (4xx except 429)
		return fmt.Errorf("notification send failed with status %d (non-retryable)", resp.StatusCode)
	}

	return fmt.Errorf("notification send failed after %d attempts: %w", maxRetries+1, lastErr)
}
