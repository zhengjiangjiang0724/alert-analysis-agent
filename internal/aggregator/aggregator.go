// Package aggregator identifies alert storms and groups related alerts to reduce noise.
//
// It implements a sliding-window aggregation algorithm that:
//  1. Groups alerts by similarity (same alertname + overlapping labels)
//  2. Merges groups whose time windows overlap
//  3. Detects topological patterns (same_pod, same_namespace, same_node, cascade)
//  4. Escalates severity when a group contains 3+ alerts within the window
package aggregator

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sort"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/model"
)

// ---------------------------------------------------------------------------
// Default configuration
// ---------------------------------------------------------------------------

const (
	// DefaultWindowDuration is the default sliding window size.
	DefaultWindowDuration = 5 * time.Minute

	// escalationThreshold is the minimum number of alerts in a group
	// that triggers automatic severity escalation to "critical".
	escalationThreshold = 3
)

// ---------------------------------------------------------------------------
// Core types
// ---------------------------------------------------------------------------

// AlertGroup represents a set of correlated alerts produced by the aggregator.
type AlertGroup struct {
	GroupID   string         `json:"groupID"`
	Alerts    []model.Alert  `json:"alerts"`
	Pattern   string         `json:"pattern"`
	StartTime time.Time      `json:"startTime"`
	EndTime   time.Time      `json:"endTime"`
	Count     int            `json:"count"`
	Severity  string         `json:"severity"`
}

// Aggregator defines the contract for alert-storm detection implementations.
type Aggregator interface {
	Aggregate(ctx context.Context, alerts []model.Alert) ([]AlertGroup, error)
}

// ---------------------------------------------------------------------------
// SlidingWindowAggregator
// ---------------------------------------------------------------------------

// SlidingWindowAggregator groups alerts using a configurable sliding time
// window. It deduplicates by fingerprint, groups by similarity, merges
// overlapping windows, detects patterns, and escalates severity when the
// number of alerts in a group exceeds a threshold.
type SlidingWindowAggregator struct {
	windowDuration time.Duration
	logger         *zap.Logger
	metrics        *Metrics
	mu             sync.Mutex
}

// NewSlidingWindowAggregator creates a new SlidingWindowAggregator.
// If windowDuration is zero the default of 5 minutes is used.
func NewSlidingWindowAggregator(windowDuration time.Duration, logger *zap.Logger) *SlidingWindowAggregator {
	if windowDuration <= 0 {
		windowDuration = DefaultWindowDuration
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	return &SlidingWindowAggregator{
		windowDuration: windowDuration,
		logger:         logger,
		metrics:        NewMetrics(),
	}
}

// Metrics returns the aggregator's metrics collector.
func (s *SlidingWindowAggregator) Metrics() *Metrics {
	return s.metrics
}

// Aggregate performs sliding-window aggregation on the provided alerts.
func (s *SlidingWindowAggregator) Aggregate(ctx context.Context, alerts []model.Alert) ([]AlertGroup, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.logger.Info("starting alert aggregation",
		zap.Int("input_alert_count", len(alerts)),
		zap.Duration("window_duration", s.windowDuration),
	)

	// Step 0 – deduplicate by fingerprint.
	deduped := s.deduplicateByFingerprint(alerts)
	s.logger.Debug("after fingerprint deduplication",
		zap.Int("original_count", len(alerts)),
		zap.Int("deduped_count", len(deduped)),
	)

	// Step 1 – sort by start time so we can apply the sliding window.
	sort.Slice(deduped, func(i, j int) bool {
		return deduped[i].StartsAt.Before(deduped[j].StartsAt)
	})

	// Step 2 – group by composite key (alertname, namespace, pod/node).
	buckets := s.groupByCompositeKey(deduped)

	// Step 3 – within each bucket, merge alerts whose time windows overlap.
	groups := s.mergeOverlappingWindows(buckets)

	// Step 4 – detect pattern for each group.
	for i := range groups {
		groups[i].Pattern = s.detectPattern(groups[i].Alerts)
	}

	// Step 5 – calculate severity (max of all alerts, escalate if threshold met).
	for i := range groups {
		groups[i].Severity = s.calculateSeverity(groups[i].Alerts)
	}

	// Step 6 – assign group IDs.
	for i := range groups {
		groups[i].GroupID = s.generateGroupID(groups[i])
		groups[i].Count = len(groups[i].Alerts)
	}

	// Update metrics.
	s.metrics.Record(len(alerts), groups)

	s.logger.Info("alert aggregation complete",
		zap.Int("input_alerts", len(alerts)),
		zap.Int("output_groups", len(groups)),
		zap.Float64("reduction_ratio", s.metrics.ReductionRatio()),
	)

	return groups, nil
}

// ---------------------------------------------------------------------------
// Step 0: Deduplication
// ---------------------------------------------------------------------------

func (s *SlidingWindowAggregator) deduplicateByFingerprint(alerts []model.Alert) []model.Alert {
	seen := make(map[string]struct{}, len(alerts))
	out := make([]model.Alert, 0, len(alerts))
	for _, a := range alerts {
		fp := a.Fingerprint
		if fp == "" {
			fp = fallbackFingerprint(a)
		}
		if _, ok := seen[fp]; ok {
			s.logger.Debug("deduplicated alert",
				zap.String("fingerprint", fp),
				zap.String("alertname", a.AlertName),
			)
			continue
		}
		seen[fp] = struct{}{}
		out = append(out, a)
	}
	return out
}

// fallbackFingerprint produces a deterministic fingerprint when none is set.
func fallbackFingerprint(a model.Alert) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s", a.AlertName, a.Namespace, a.Pod, a.Node, a.StartsAt.Format(time.RFC3339Nano))
	return fmt.Sprintf("%x", h.Sum(nil))[:16]
}

// ---------------------------------------------------------------------------
// Step 1: Composite-key grouping
// ---------------------------------------------------------------------------

// compositeKey returns a grouping key for an alert: (namespace, pod/node).
// We don't include alertname here because we want to group related alerts
// from the same source even if they have different names (e.g., HighCPU and
// HighMemory from the same pod).
func compositeKey(a model.Alert) string {
	target := a.Pod
	if target == "" {
		target = a.Node
	}
	return fmt.Sprintf("%s|%s", a.Namespace, target)
}

func (s *SlidingWindowAggregator) groupByCompositeKey(alerts []model.Alert) map[string][]model.Alert {
	buckets := make(map[string][]model.Alert)
	for _, a := range alerts {
		key := compositeKey(a)
		buckets[key] = append(buckets[key], a)
	}
	s.logger.Debug("grouped alerts by composite key",
		zap.Int("bucket_count", len(buckets)),
	)
	return buckets
}

// ---------------------------------------------------------------------------
// Step 2: Merge overlapping time windows
// ---------------------------------------------------------------------------

func (s *SlidingWindowAggregator) mergeOverlappingWindows(buckets map[string][]model.Alert) []AlertGroup {
	var groups []AlertGroup

	for _, bucket := range buckets {
		// Alerts are already sorted by StartsAt from the outer sort.
		sort.Slice(bucket, func(i, j int) bool {
			return bucket[i].StartsAt.Before(bucket[j].StartsAt)
		})

		// Greedily merge into groups whose window spans [earliest, latest+window].
		var current *AlertGroup
		for _, a := range bucket {
			if current == nil {
				current = &AlertGroup{
					Alerts:    []model.Alert{a},
					StartTime: a.StartsAt,
					EndTime:   effectiveEndTime(a),
				}
				continue
			}

			windowEnd := current.StartTime.Add(s.windowDuration)
			alertEnd := effectiveEndTime(a)

			if a.StartsAt.Before(windowEnd) || a.StartsAt.Equal(windowEnd) {
				// Overlap – merge into current group.
				current.Alerts = append(current.Alerts, a)
				if alertEnd.After(current.EndTime) {
					current.EndTime = alertEnd
				}
			} else {
				// No overlap – flush current group and start a new one.
				groups = append(groups, *current)
				current = &AlertGroup{
					Alerts:    []model.Alert{a},
					StartTime: a.StartsAt,
					EndTime:   alertEnd,
				}
			}
		}

		if current != nil {
			groups = append(groups, *current)
		}
	}

	s.logger.Debug("merged overlapping windows",
		zap.Int("group_count", len(groups)),
	)
	return groups
}

// effectiveEndTime returns the alert's EndsAt if set, otherwise StartsAt.
func effectiveEndTime(a model.Alert) time.Time {
	if !a.EndsAt.IsZero() {
		return a.EndsAt
	}
	return a.StartsAt
}

// ---------------------------------------------------------------------------
// Step 3: Pattern detection
// ---------------------------------------------------------------------------

const (
	PatternSamePod       = "same_pod"
	PatternSameNamespace = "same_namespace"
	PatternSameNode      = "same_node"
	PatternCascade       = "cascade"
	PatternNone          = "none"
)

// detectPattern analyses a slice of alerts and returns the best-matching pattern.
// Priority: cascade > same_pod > same_node > same_namespace > none.
func (s *SlidingWindowAggregator) detectPattern(alerts []model.Alert) string {
	if len(alerts) < 2 {
		return PatternNone
	}

	// Check cascade first – it's the highest priority pattern.
	if isCascade(alerts) {
		s.logger.Debug("detected cascade pattern",
			zap.Int("alert_count", len(alerts)),
		)
		return PatternCascade
	}

	pods := uniqueValues(alerts, func(a model.Alert) string { return a.Pod })
	nodes := uniqueValues(alerts, func(a model.Alert) string { return a.Node })
	namespaces := uniqueValues(alerts, func(a model.Alert) string { return a.Namespace })

	// same_pod: all alerts share the same non-empty pod.
	if len(pods) == 1 && pods[0] != "" {
		s.logger.Debug("detected same_pod pattern",
			zap.String("pod", pods[0]),
			zap.Int("alert_count", len(alerts)),
		)
		return PatternSamePod
	}

	// same_node: all alerts share the same non-empty node.
	if len(nodes) == 1 && nodes[0] != "" {
		s.logger.Debug("detected same_node pattern",
			zap.String("node", nodes[0]),
			zap.Int("alert_count", len(alerts)),
		)
		return PatternSameNode
	}

	// same_namespace: all alerts share the same non-empty namespace but differ on pod/node.
	if len(namespaces) == 1 && namespaces[0] != "" {
		s.logger.Debug("detected same_namespace pattern",
			zap.String("namespace", namespaces[0]),
			zap.Int("alert_count", len(alerts)),
		)
		return PatternSameNamespace
	}

	return PatternNone
}

// isCascade infers a dependency-chain pattern by looking for the label
// "depends_on" or by detecting alerts that appear sequentially with
// increasing severity levels. A cascade is characterised by different
// alert names arriving in a strict temporal sequence with each
// subsequent alert starting after the previous one.
func isCascade(alerts []model.Alert) bool {
	if len(alerts) < 2 {
		return false
	}

	// Check for explicit dependency labels (highest priority).
	for _, a := range alerts {
		if _, ok := a.Labels["depends_on"]; ok {
			return true
		}
		if _, ok := a.Labels["caused_by"]; ok {
			return true
		}
	}

	// Heuristic: require at least 3 different alert names appearing in
	// strict temporal order to reduce false positives.
	sorted := make([]model.Alert, len(alerts))
	copy(sorted, alerts)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].StartsAt.Before(sorted[j].StartsAt)
	})

	names := make(map[string]bool)
	for _, a := range sorted {
		names[a.AlertName] = true
	}
	if len(names) < 3 {
		return false
	}

	// Check strict temporal ordering (each alert starts after the previous).
	for i := 1; i < len(sorted); i++ {
		if !sorted[i].StartsAt.After(sorted[i-1].StartsAt) {
			return false
		}
	}

	// Check that at least one alert references a shared resource.
	sharedPod := hasSharedValue(sorted, func(a model.Alert) string { return a.Pod })
	sharedNode := hasSharedValue(sorted, func(a model.Alert) string { return a.Node })
	sharedNamespace := hasSharedValue(sorted, func(a model.Alert) string { return a.Namespace })

	return sharedPod || sharedNode || sharedNamespace
}

// hasSharedValue returns true if at least two alerts share a non-empty
// value returned by the extractor.
func hasSharedValue(alerts []model.Alert, extractor func(model.Alert) string) bool {
	seen := make(map[string]int)
	for _, a := range alerts {
		v := extractor(a)
		if v == "" {
			continue
		}
		seen[v]++
		if seen[v] >= 2 {
			return true
		}
	}
	return false
}

// uniqueValues returns the set of unique non-empty values produced by the extractor.
func uniqueValues(alerts []model.Alert, extractor func(model.Alert) string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, a := range alerts {
		v := extractor(a)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Step 4: Severity calculation and escalation
// ---------------------------------------------------------------------------

// severityRank maps severity strings to a numeric rank for comparison.
var severityRank = map[string]int{
	"info":     0,
	"warning":  1,
	"critical": 2,
}

// calculateSeverity returns the maximum severity of the alerts in the group.
// If the group contains escalationThreshold or more alerts, the severity is
// automatically escalated to "critical".
func (s *SlidingWindowAggregator) calculateSeverity(alerts []model.Alert) string {
	maxRank := -1
	maxSeverity := "info"

	for _, a := range alerts {
		rank, ok := severityRank[a.Severity]
		if !ok {
			rank = 0 // unknown severities treated as info
		}
		if rank > maxRank {
			maxRank = rank
			maxSeverity = a.Severity
		}
	}

	if len(alerts) >= escalationThreshold {
		if maxSeverity != "critical" {
			s.logger.Info("severity escalated to critical",
				zap.Int("alert_count", len(alerts)),
				zap.String("original_severity", maxSeverity),
				zap.Int("threshold", escalationThreshold),
			)
		}
		return "critical"
	}

	return maxSeverity
}

// ---------------------------------------------------------------------------
// Step 5: Group ID generation
// ---------------------------------------------------------------------------

func (s *SlidingWindowAggregator) generateGroupID(g AlertGroup) string {
	h := sha256.New()
	for _, a := range g.Alerts {
		fp := a.Fingerprint
		if fp == "" {
			fp = fallbackFingerprint(a)
		}
		fmt.Fprint(h, fp)
	}
	return fmt.Sprintf("agg-%x", h.Sum(nil))[:16]
}
