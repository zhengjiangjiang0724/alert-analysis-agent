package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sre/alert-analysis-agent/internal/model"
	"go.uber.org/zap"
)

// SlackNotifier sends Block Kit messages to a Slack incoming webhook.
type SlackNotifier struct {
	webhookURL string
	timeout    time.Duration
	logger     *zap.Logger
}

// slackMessage is the top-level payload for a Slack webhook.
type slackMessage struct {
	Blocks []slackBlock `json:"blocks"`
}

// slackBlock represents a single Block Kit block.
type slackBlock struct {
	Type     string          `json:"type"`
	Text     *slackTextObj   `json:"text,omitempty"`
	Fields   []slackTextObj  `json:"fields,omitempty"`
	Elements []slackTextObj  `json:"elements,omitempty"`
}

// slackTextObj represents a text composition object.
type slackTextObj struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Send delivers an analysis result as a Block Kit message to Slack.
func (s *SlackNotifier) Send(ctx context.Context, result *model.AnalysisResult) error {
	if result == nil {
		return fmt.Errorf("analysis result is nil")
	}

	msg := s.buildMessage(result)

	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal slack message: %w", err)
	}

	httpCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(httpCtx, http.MethodPost, s.webhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create slack request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}

	s.logger.Info("sending slack notification",
		zap.String("alert", result.Alert.AlertName),
		zap.String("severity", result.Alert.Severity),
	)

	client := &http.Client{Timeout: s.timeout}
	return sendWithRetry(ctx, client, req, s.logger)
}

// buildMessage constructs the Slack Block Kit message from an analysis result.
func (s *SlackNotifier) buildMessage(result *model.AnalysisResult) slackMessage {
	alert := result.Alert
	severityEmoji := severityEmoji(alert.Severity)

	blocks := []slackBlock{
		// Header
		{
			Type: "header",
			Text: &slackTextObj{
				Type: "plain_text",
				Text: fmt.Sprintf("%s %s [%s]", severityEmoji, alert.AlertName, strings.ToUpper(alert.Severity)),
			},
		},
		// Alert info section with fields
		{
			Type: "section",
			Fields: []slackTextObj{
				{Type: "mrkdwn", Text: fmt.Sprintf("*Alert Name:*\n%s", alert.AlertName)},
				{Type: "mrkdwn", Text: fmt.Sprintf("*Severity:*\n%s", alert.Severity)},
				{Type: "mrkdwn", Text: fmt.Sprintf("*Namespace:*\n%s", alert.Namespace)},
				{Type: "mrkdwn", Text: fmt.Sprintf("*Pod:*\n%s", alert.Pod)},
				{Type: "mrkdwn", Text: fmt.Sprintf("*Node:*\n%s", alert.Node)},
				{Type: "mrkdwn", Text: fmt.Sprintf("*Duration:*\n%s", alert.Duration().Round(time.Second))},
			},
		},
		// Divider
		{Type: "divider"},
		// Severity Assessment
		{
			Type: "section",
			Text: &slackTextObj{
				Type: "mrkdwn",
				Text: fmt.Sprintf("*📊 Severity Assessment*\n%s", result.SeverityAssessment),
			},
		},
		// Root Cause Hypothesis
		{
			Type: "section",
			Text: &slackTextObj{
				Type: "mrkdwn",
				Text: fmt.Sprintf("*🔍 Root Cause Hypothesis*\n%s", result.RootCauseHypothesis),
			},
		},
	}

	// Related Metrics
	if len(result.RelatedMetrics) > 0 {
		metricsText := "*📈 Related Metrics*\n"
		for _, m := range result.RelatedMetrics {
			metricsText += fmt.Sprintf("• %s\n", m)
		}
		blocks = append(blocks, slackBlock{
			Type: "section",
			Text: &slackTextObj{Type: "mrkdwn", Text: metricsText},
		})
	}

	// Suggested Actions
	if len(result.SuggestedActions) > 0 {
		actionsText := "*🛠️ Suggested Actions*\n"
		for i, action := range result.SuggestedActions {
			actionsText += fmt.Sprintf("%d. %s\n", i+1, action)
		}
		blocks = append(blocks, slackBlock{
			Type: "section",
			Text: &slackTextObj{Type: "mrkdwn", Text: actionsText},
		})
	}

	// Confidence Score
	blocks = append(blocks, slackBlock{
		Type: "section",
		Text: &slackTextObj{
			Type: "mrkdwn",
			Text: fmt.Sprintf("*🎯 Confidence Score:* %.0f%%", result.ConfidenceScore*100),
		},
	})

	// Divider before footer
	blocks = append(blocks, slackBlock{Type: "divider"})

	// Context block with timestamp
	blocks = append(blocks, slackBlock{
		Type: "context",
		Elements: []slackTextObj{
			{
				Type: "mrkdwn",
				Text: fmt.Sprintf("Analysis completed at %s", result.AnalysisTime.Format(time.RFC3339)),
			},
		},
	})

	return slackMessage{Blocks: blocks}
}

// severityEmoji returns an emoji indicator for the alert severity.
func severityEmoji(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "🔴"
	case "warning":
		return "🟠"
	case "info":
		return "🔵"
	default:
		return "⚪"
	}
}
