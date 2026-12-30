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
	Alert               *Alert    `json:"alert"`
	SeverityAssessment  string    `json:"severityAssessment"`
	RootCauseHypothesis string    `json:"rootCauseHypothesis"`
	RelatedMetrics      []string  `json:"relatedMetrics"`
	SuggestedActions    []string  `json:"suggestedActions"`
	ConfidenceScore     float64   `json:"confidenceScore"`
	AnalysisTime        time.Time `json:"analysisTime"`
	RawLLMOutput        string    `json:"rawLLMOutput"`
}

// ChatResponse holds the result of a multi-turn chat interaction.
// Reply always preserves the assistant's text answer (including natural-language
// follow-up answers), while Analysis is populated when the reply contains
// structured analysis JSON.
type ChatResponse struct {
	SessionID string          `json:"session_id"`
	Reply     string          `json:"reply"`
	Analysis  *AnalysisResult `json:"analysis,omitempty"`
}

// ---------------------------------------------------------------------------
// Alertmanager webhook payload types (incoming JSON structure)
// ---------------------------------------------------------------------------

// AlertmanagerPayload represents the top-level JSON body from an Alertmanager webhook.
type AlertmanagerPayload struct {
	Version           string              `json:"version"`
	GroupKey          string              `json:"groupKey"`
	Truncated         int                 `json:"truncated"`
	Status            string              `json:"status"`
	Receiver          string              `json:"receiver"`
	GroupLabels       map[string]string   `json:"groupLabels"`
	CommonLabels      map[string]string   `json:"commonLabels"`
	CommonAnnotations map[string]string   `json:"commonAnnotations"`
	ExternalURL       string              `json:"externalURL"`
	Alerts            []AlertmanagerAlert `json:"alerts"`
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
