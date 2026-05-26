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

// FeishuNotifier sends interactive card messages to a Feishu/Lark webhook.
type FeishuNotifier struct {
	webhookURL string
	timeout    time.Duration
	logger     *zap.Logger
}

// feishuMessage is the top-level payload for a Feishu webhook.
type feishuMessage struct {
	MsgType string     `json:"msg_type"`
	Card    feishuCard `json:"card"`
}

// feishuCard represents the interactive card structure.
type feishuCard struct {
	Header   feishuHeader    `json:"header"`
	Elements []feishuElement `json:"elements"`
}

// feishuHeader is the card header with title and color.
type feishuHeader struct {
	Title    feishuText        `json:"title"`
	Template string            `json:"template"` // red, orange, blue, etc.
}

// feishuText represents a text element.
type feishuText struct {
	Tag     string `json:"tag"`
	Content string `json:"content"`
}

// feishuElement represents a card element (div, hr, note, etc.)
type feishuElement struct {
	Tag      string          `json:"tag"`
	Text     *feishuText     `json:"text,omitempty"`
	Fields   []feishuField   `json:"fields,omitempty"`
	Elements []feishuElement `json:"elements,omitempty"`
}

// feishuField represents a field in a div element.
type feishuField struct {
	IsShort bool       `json:"is_short"`
	Text    feishuText `json:"text"`
}

// severityColor maps alert severity to Feishu card header colors.
func severityColor(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "red"
	case "warning":
		return "orange"
	case "info":
		return "blue"
	default:
		return "grey"
	}
}

// Send delivers an analysis result as an interactive card to Feishu.
func (f *FeishuNotifier) Send(ctx context.Context, result *model.AnalysisResult) error {
	if result == nil {
		return fmt.Errorf("analysis result is nil")
	}

	card := f.buildCard(result)
	msg := feishuMessage{
		MsgType: "interactive",
		Card:    card,
	}

	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal feishu message: %w", err)
	}

	httpCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(httpCtx, http.MethodPost, f.webhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create feishu request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}

	f.logger.Info("sending feishu notification",
		zap.String("alert", result.Alert.AlertName),
		zap.String("severity", result.Alert.Severity),
	)

	client := &http.Client{Timeout: f.timeout}
	return sendWithRetry(ctx, client, req, f.logger)
}

// buildCard constructs the Feishu interactive card from an analysis result.
func (f *FeishuNotifier) buildCard(result *model.AnalysisResult) feishuCard {
	alert := result.Alert
	color := severityColor(alert.Severity)

	header := feishuHeader{
		Title: feishuText{
			Tag:     "plain_text",
			Content: fmt.Sprintf("🚨 %s [%s]", alert.AlertName, strings.ToUpper(alert.Severity)),
		},
		Template: color,
	}

	// 基本信息 (Basic Info) section
	basicInfoFields := []feishuField{
		{IsShort: true, Text: feishuText{Tag: "lark_md", Content: fmt.Sprintf("**AlertName:** %s", alert.AlertName)}},
		{IsShort: true, Text: feishuText{Tag: "lark_md", Content: fmt.Sprintf("**Severity:** %s", alert.Severity)}},
		{IsShort: true, Text: feishuText{Tag: "lark_md", Content: fmt.Sprintf("**Namespace:** %s", alert.Namespace)}},
		{IsShort: true, Text: feishuText{Tag: "lark_md", Content: fmt.Sprintf("**Pod:** %s", alert.Pod)}},
		{IsShort: true, Text: feishuText{Tag: "lark_md", Content: fmt.Sprintf("**Duration:** %s", alert.Duration().Round(time.Second))}},
	}

	elements := []feishuElement{
		{Tag: "div", Fields: basicInfoFields},
		{Tag: "hr"},
		// 严重性评估 (Severity Assessment)
		{Tag: "div", Text: &feishuText{
			Tag:     "lark_md",
			Content: fmt.Sprintf("**📊 严重性评估**\n%s", result.SeverityAssessment),
		}},
		{Tag: "hr"},
		// 根因假设 (Root Cause Hypothesis)
		{Tag: "div", Text: &feishuText{
			Tag:     "lark_md",
			Content: fmt.Sprintf("**🔍 根因假设**\n%s", result.RootCauseHypothesis),
		}},
		{Tag: "hr"},
	}

	// 相关指标 (Related Metrics) as bullet list
	if len(result.RelatedMetrics) > 0 {
		metricsList := "**📈 相关指标**\n"
		for _, m := range result.RelatedMetrics {
			metricsList += fmt.Sprintf("• %s\n", m)
		}
		elements = append(elements, feishuElement{
			Tag:  "div",
			Text: &feishuText{Tag: "lark_md", Content: metricsList},
		})
		elements = append(elements, feishuElement{Tag: "hr"})
	}

	// 处置建议 (Suggested Actions) as numbered list
	if len(result.SuggestedActions) > 0 {
		actionsList := "**🛠️ 处置建议**\n"
		for i, action := range result.SuggestedActions {
			actionsList += fmt.Sprintf("%d. %s\n", i+1, action)
		}
		elements = append(elements, feishuElement{
			Tag:  "div",
			Text: &feishuText{Tag: "lark_md", Content: actionsList},
		})
		elements = append(elements, feishuElement{Tag: "hr"})
	}

	// 置信度 (Confidence Score)
	confidenceText := fmt.Sprintf("**🎯 置信度:** %.0f%%", result.ConfidenceScore*100)
	elements = append(elements, feishuElement{
		Tag:  "div",
		Text: &feishuText{Tag: "lark_md", Content: confidenceText},
	})

	// Footer: analysis timestamp
	footer := feishuElement{
		Tag: "note",
		Elements: []feishuElement{
			{Tag: "plain_text", Text: &feishuText{
				Tag:     "plain_text",
				Content: fmt.Sprintf("分析时间: %s", result.AnalysisTime.Format("2006-01-02 15:04:05 MST")),
			}},
		},
	}
	elements = append(elements, footer)

	return feishuCard{
		Header:   header,
		Elements: elements,
	}
}
