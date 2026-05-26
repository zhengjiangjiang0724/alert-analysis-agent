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

// DingTalkNotifier sends markdown messages to a DingTalk webhook.
type DingTalkNotifier struct {
	webhookURL string
	timeout    time.Duration
	logger     *zap.Logger
}

// dingTalkMessage is the top-level payload for a DingTalk webhook.
type dingTalkMessage struct {
	MsgType  string              `json:"msgtype"`
	Markdown dingTalkMarkdown    `json:"markdown"`
}

// dingTalkMarkdown holds the markdown content for a DingTalk message.
type dingTalkMarkdown struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

// Send delivers an analysis result as a markdown message to DingTalk.
func (d *DingTalkNotifier) Send(ctx context.Context, result *model.AnalysisResult) error {
	if result == nil {
		return fmt.Errorf("analysis result is nil")
	}

	msg := d.buildMessage(result)

	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal dingtalk message: %w", err)
	}

	httpCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(httpCtx, http.MethodPost, d.webhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create dingtalk request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}

	d.logger.Info("sending dingtalk notification",
		zap.String("alert", result.Alert.AlertName),
		zap.String("severity", result.Alert.Severity),
	)

	client := &http.Client{Timeout: d.timeout}
	return sendWithRetry(ctx, client, req, d.logger)
}

// buildMessage constructs the DingTalk markdown message from an analysis result.
func (d *DingTalkNotifier) buildMessage(result *model.AnalysisResult) dingTalkMessage {
	alert := result.Alert

	var b strings.Builder

	// Title line with severity badge
	b.WriteString(fmt.Sprintf("## %s 告警: %s\n\n", severityBadge(alert.Severity), alert.AlertName))

	// Basic Info section
	b.WriteString("### 基本信息\n\n")
	b.WriteString(fmt.Sprintf("- **告警名称**: %s\n", alert.AlertName))
	b.WriteString(fmt.Sprintf("- **严重性**: %s\n", alert.Severity))
	b.WriteString(fmt.Sprintf("- **命名空间**: %s\n", alert.Namespace))
	b.WriteString(fmt.Sprintf("- **Pod**: %s\n", alert.Pod))
	b.WriteString(fmt.Sprintf("- **节点**: %s\n", alert.Node))
	b.WriteString(fmt.Sprintf("- **持续时间**: %s\n\n", alert.Duration().Round(time.Second)))

	// Severity Assessment
	b.WriteString("### 严重性评估\n\n")
	b.WriteString(fmt.Sprintf("%s\n\n", result.SeverityAssessment))

	// Root Cause Hypothesis
	b.WriteString("### 根因假设\n\n")
	b.WriteString(fmt.Sprintf("%s\n\n", result.RootCauseHypothesis))

	// Related Metrics
	if len(result.RelatedMetrics) > 0 {
		b.WriteString("### 相关指标\n\n")
		for _, m := range result.RelatedMetrics {
			b.WriteString(fmt.Sprintf("- %s\n", m))
		}
		b.WriteString("\n")
	}

	// Suggested Actions
	if len(result.SuggestedActions) > 0 {
		b.WriteString("### 处置建议\n\n")
		for i, action := range result.SuggestedActions {
			b.WriteString(fmt.Sprintf("%d. %s\n", i+1, action))
		}
		b.WriteString("\n")
	}

	// Confidence Score
	b.WriteString(fmt.Sprintf("### 置信度\n\n**%.0f%%**\n\n", result.ConfidenceScore*100))

	// Footer
	b.WriteString("---\n")
	b.WriteString(fmt.Sprintf("> 分析时间: %s\n", result.AnalysisTime.Format("2006-01-02 15:04:05 MST")))

	title := fmt.Sprintf("%s %s [%s]", severityBadge(alert.Severity), alert.AlertName, alert.Severity)

	return dingTalkMessage{
		MsgType: "markdown",
		Markdown: dingTalkMarkdown{
			Title: title,
			Text:  b.String(),
		},
	}
}

// severityBadge returns a text badge for the alert severity level.
func severityBadge(severity string) string {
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
