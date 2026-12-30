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
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/metrics"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/model"
)

// DingTalkNotifier sends markdown messages to a DingTalk webhook.
type DingTalkNotifier struct {
	webhookURL  string
	secret      string
	timeout     time.Duration
	baseBackoff time.Duration
	client      *http.Client
	logger      *zap.Logger
}

// dingTalkMessage is the top-level payload for a DingTalk webhook.
type dingTalkMessage struct {
	MsgType  string           `json:"msgtype"`
	Markdown dingTalkMarkdown `json:"markdown"`
}

// dingTalkMarkdown holds the markdown content for a DingTalk message.
type dingTalkMarkdown struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

// dingTalkAPIResponse represents DingTalk's JSON response payload, which returns
// HTTP 200 even when errcode != 0 (e.g. invalid signature or keyword mismatch).
type dingTalkAPIResponse struct {
	ErrCode int    `json:"errcode"`
	ErrMsg  string `json:"errmsg"`
}

// signDingTalkURL appends DingTalk's HMAC-SHA256 timestamp and sign query
// parameters to rawURL.
func signDingTalkURL(rawURL, secret string, tsMillis int64) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("failed to parse dingtalk webhook URL: %w", err)
	}

	stringToSign := fmt.Sprintf("%d\n%s", tsMillis, secret)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(stringToSign))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	q := u.Query()
	q.Set("timestamp", strconv.FormatInt(tsMillis, 10))
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func validateDingTalkResponse(_ int, body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	var resp dingTalkAPIResponse
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return fmt.Errorf("dingtalk returned invalid JSON response: %w", err)
	}
	if resp.ErrCode != 0 {
		return fmt.Errorf("dingtalk API error (errcode=%d): %s", resp.ErrCode, resp.ErrMsg)
	}
	return nil
}

// Send delivers an analysis result as a markdown message to DingTalk.
func (d *DingTalkNotifier) Send(ctx context.Context, result *model.AnalysisResult) error {
	if result == nil || result.Alert == nil {
		metrics.RecordNotification("dingtalk", "failed")
		return fmt.Errorf("analysis result and alert must not be nil")
	}

	logger := d.logger
	if logger == nil {
		logger = zap.NewNop()
	}

	msg := d.buildMessage(result)

	body, err := json.Marshal(msg)
	if err != nil {
		metrics.RecordNotification("dingtalk", "failed")
		return fmt.Errorf("failed to marshal dingtalk message: %w", err)
	}

	targetURL := d.webhookURL
	if d.secret != "" {
		targetURL, err = signDingTalkURL(d.webhookURL, d.secret, time.Now().UnixMilli())
		if err != nil {
			metrics.RecordNotification("dingtalk", "failed")
			return err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		metrics.RecordNotification("dingtalk", "failed")
		return fmt.Errorf("failed to create dingtalk request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}

	logger.Info("sending dingtalk notification",
		zap.String("alert", result.Alert.AlertName),
		zap.String("severity", result.Alert.Severity),
	)

	timeout := d.timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	err = sendWithRetryValidated(ctx, d.client, req, timeout, d.baseBackoff, logger, validateDingTalkResponse)
	if err != nil {
		metrics.RecordNotification("dingtalk", "failed")
		return err
	}
	metrics.RecordNotification("dingtalk", "sent")
	return nil
}

// buildMessage constructs the DingTalk markdown message from an analysis result.
func (d *DingTalkNotifier) buildMessage(result *model.AnalysisResult) dingTalkMessage {
	alert := result.Alert
	if alert == nil {
		alert = &model.Alert{}
	}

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
