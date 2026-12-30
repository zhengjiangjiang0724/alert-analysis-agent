package notifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/metrics"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/model"
)

// FeishuNotifier sends interactive card messages to a Feishu/Lark webhook.
type FeishuNotifier struct {
	webhookURL  string
	secret      string
	timeout     time.Duration
	baseBackoff time.Duration
	client      *http.Client
	logger      *zap.Logger
}

// feishuMessage is the top-level payload for a Feishu webhook.
type feishuMessage struct {
	Timestamp string     `json:"timestamp,omitempty"`
	Sign      string     `json:"sign,omitempty"`
	MsgType   string     `json:"msg_type"`
	Card      feishuCard `json:"card"`
}

// feishuCard represents the interactive card structure.
type feishuCard struct {
	Header   feishuHeader    `json:"header"`
	Elements []feishuElement `json:"elements"`
}

// feishuHeader is the card header with title and color.
type feishuHeader struct {
	Title    feishuText `json:"title"`
	Template string     `json:"template"` // red, orange, blue, etc.
}

// feishuText represents a text element.
type feishuText struct {
	Tag     string `json:"tag"`
	Content string `json:"content"`
}

// feishuElement represents a card element (div, hr, note, plain_text, etc.).
type feishuElement struct {
	Tag      string          `json:"tag"`
	Content  string          `json:"content,omitempty"`
	Text     *feishuText     `json:"text,omitempty"`
	Fields   []feishuField   `json:"fields,omitempty"`
	Elements []feishuElement `json:"elements,omitempty"`
}

// feishuField represents a field in a div element.
type feishuField struct {
	IsShort bool       `json:"is_short"`
	Text    feishuText `json:"text"`
}

// feishuAPIResponse represents both v2 (code/msg) and legacy (StatusCode/StatusMessage)
// Feishu webhook responses, which return HTTP 200 even on business errors.
type feishuAPIResponse struct {
	Code          int    `json:"code"`
	Msg           string `json:"msg"`
	StatusCode    int    `json:"StatusCode"`
	StatusMessage string `json:"StatusMessage"`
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

// signFeishu computes the HMAC-SHA256 webhook signature specified by Feishu:
// key = "<timestamp>\n<secret>", message = empty, base64-encoded.
func signFeishu(secret string, timestamp int64) string {
	stringToSign := fmt.Sprintf("%d\n%s", timestamp, secret)
	mac := hmac.New(sha256.New, []byte(stringToSign))
	_, _ = mac.Write(nil)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func validateFeishuResponse(_ int, body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	var resp feishuAPIResponse
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return fmt.Errorf("feishu returned invalid JSON response: %w", err)
	}
	if resp.Code != 0 {
		return fmt.Errorf("feishu API error (code=%d): %s", resp.Code, resp.Msg)
	}
	if resp.StatusCode != 0 {
		return fmt.Errorf("feishu API error (StatusCode=%d): %s", resp.StatusCode, resp.StatusMessage)
	}
	return nil
}

// Send delivers an analysis result as an interactive card to Feishu.
func (f *FeishuNotifier) Send(ctx context.Context, result *model.AnalysisResult) error {
	if result == nil || result.Alert == nil {
		metrics.RecordNotification("feishu", "failed")
		return fmt.Errorf("analysis result and alert must not be nil")
	}

	logger := f.logger
	if logger == nil {
		logger = zap.NewNop()
	}

	card := f.buildCard(result)
	msg := feishuMessage{
		MsgType: "interactive",
		Card:    card,
	}

	if f.secret != "" {
		ts := time.Now().Unix()
		msg.Timestamp = strconv.FormatInt(ts, 10)
		msg.Sign = signFeishu(f.secret, ts)
	}

	body, err := json.Marshal(msg)
	if err != nil {
		metrics.RecordNotification("feishu", "failed")
		return fmt.Errorf("failed to marshal feishu message: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.webhookURL, bytes.NewReader(body))
	if err != nil {
		metrics.RecordNotification("feishu", "failed")
		return fmt.Errorf("failed to create feishu request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}

	logger.Info("sending feishu notification",
		zap.String("alert", result.Alert.AlertName),
		zap.String("severity", result.Alert.Severity),
	)

	timeout := f.timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	err = sendWithRetryValidated(ctx, f.client, req, timeout, f.baseBackoff, logger, validateFeishuResponse)
	if err != nil {
		metrics.RecordNotification("feishu", "failed")
		return err
	}
	metrics.RecordNotification("feishu", "sent")
	return nil
}

// buildCard constructs the Feishu interactive card from an analysis result.
func (f *FeishuNotifier) buildCard(result *model.AnalysisResult) feishuCard {
	alert := result.Alert
	if alert == nil {
		alert = &model.Alert{}
	}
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

	// Footer: Feishu card spec requires note.elements entries to be direct
	// {"tag":"plain_text","content":"..."} objects without a nested "text" key.
	footer := feishuElement{
		Tag: "note",
		Elements: []feishuElement{
			{
				Tag:     "plain_text",
				Content: fmt.Sprintf("分析时间: %s", result.AnalysisTime.Format("2006-01-02 15:04:05 MST")),
			},
		},
	}
	elements = append(elements, footer)

	return feishuCard{
		Header:   header,
		Elements: elements,
	}
}
