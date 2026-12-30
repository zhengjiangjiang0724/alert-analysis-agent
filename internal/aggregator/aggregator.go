// Package aggregator identifies alert storms and groups related alerts to reduce noise.
//
// It implements a thread-safe cross-request sliding-window aggregation algorithm that:
//  1. Deduplicates alerts within and across requests inside the active window
//  2. Groups alerts hierarchically (pod/node/namespace and non-K8s alertname+core labels)
//  3. Rolls up correlated same-node and same-namespace storms across overlapping windows
//  4. Detects topological patterns (cascade, same_pod, same_node, same_namespace, none)
//  5. Escalates severity when a group reaches the configurable escalation threshold
//  6. Produces deterministically sorted alert groups
package aggregator

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/metrics"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/model"
)

// ---------------------------------------------------------------------------
// Default configuration
// ---------------------------------------------------------------------------

const (
	// DefaultWindowDuration is the default sliding window size.
	DefaultWindowDuration = 5 * time.Minute

	// DefaultEscalationThreshold is the default minimum number of alerts in a
	// group that triggers automatic severity escalation to "critical".
	DefaultEscalationThreshold = 3

	// DefaultMaxBufferSize bounds the cross-request sliding-window buffer.
	DefaultMaxBufferSize = 10000
)

// coreNonK8sLabels defines the prioritized identifying labels used to bucket
// non-Kubernetes alerts (those without namespace, pod, and node).
var coreNonK8sLabels = []string{
	"service",
	"job",
	"app",
	"component",
	"cluster",
	"env",
	"environment",
	"instance",
	"host",
	"database",
	"db",
	"target",
}

// ---------------------------------------------------------------------------
// Core types
// ---------------------------------------------------------------------------

// AlertGroup represents a set of correlated alerts produced by the aggregator.
type AlertGroup struct {
	GroupID   string        `json:"groupID"`
	Alerts    []model.Alert `json:"alerts"`
	Pattern   string        `json:"pattern"`
	StartTime time.Time     `json:"startTime"`
	EndTime   time.Time     `json:"endTime"`
	Count     int           `json:"count"`
	Severity  string        `json:"severity"`
}

// Aggregator defines the contract for alert-storm detection implementations.
type Aggregator interface {
	Aggregate(ctx context.Context, alerts []model.Alert) ([]AlertGroup, error)
}

// Option configures a SlidingWindowAggregator.
type Option func(*SlidingWindowAggregator)

// WithEscalationThreshold configures the minimum number of alerts in a group
// required to escalate group severity to "critical".
func WithEscalationThreshold(threshold int) Option {
	return func(s *SlidingWindowAggregator) {
		if threshold >= 1 {
			s.escalationThreshold = threshold
		}
	}
}

// WithMaxBufferSize sets the maximum number of alerts retained in the
// cross-request sliding-window buffer before oldest entries are evicted.
func WithMaxBufferSize(maxSize int) Option {
	return func(s *SlidingWindowAggregator) {
		if maxSize >= 1 {
			s.maxBufferSize = maxSize
		}
	}
}

// WithClock overrides the clock used for cross-request window expiration (useful for tests).
func WithClock(clock func() time.Time) Option {
	return func(s *SlidingWindowAggregator) {
		if clock != nil {
			s.clock = clock
		}
	}
}

type bufferedAlert struct {
	alert      model.Alert
	fp         string
	observedAt time.Time
}

// ---------------------------------------------------------------------------
// SlidingWindowAggregator
// ---------------------------------------------------------------------------

// SlidingWindowAggregator groups alerts using a configurable sliding time
// window with thread-safe cross-request buffering and bounded eviction.
type SlidingWindowAggregator struct {
	windowDuration      time.Duration
	escalationThreshold int
	maxBufferSize       int
	clock               func() time.Time
	logger              *zap.Logger
	metrics             *Metrics

	mu     sync.Mutex
	buffer []bufferedAlert
	seen   map[string]time.Time
}

// NewSlidingWindowAggregator creates a new SlidingWindowAggregator with default
// options. If windowDuration is zero, DefaultWindowDuration (5m) is used.
func NewSlidingWindowAggregator(windowDuration time.Duration, logger *zap.Logger) *SlidingWindowAggregator {
	return NewSlidingWindowAggregatorWithOptions(windowDuration, logger)
}

// NewSlidingWindowAggregatorWithOptions creates a SlidingWindowAggregator with
// optional configuration overrides (e.g. escalation threshold, buffer limit).
func NewSlidingWindowAggregatorWithOptions(windowDuration time.Duration, logger *zap.Logger, opts ...Option) *SlidingWindowAggregator {
	if windowDuration <= 0 {
		windowDuration = DefaultWindowDuration
	}
	if logger == nil {
		logger = zap.NewNop()
	}

	s := &SlidingWindowAggregator{
		windowDuration:      windowDuration,
		escalationThreshold: DefaultEscalationThreshold,
		maxBufferSize:       DefaultMaxBufferSize,
		clock:               time.Now,
		logger:              logger,
		metrics:             NewMetrics(),
		seen:                make(map[string]time.Time),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	return s
}

// Metrics returns the aggregator's metrics collector.
func (s *SlidingWindowAggregator) Metrics() *Metrics {
	return s.metrics
}

// Aggregate performs thread-safe cross-request sliding-window deduplication
// and hierarchical topological aggregation on the provided alerts.
func (s *SlidingWindowAggregator) Aggregate(ctx context.Context, alerts []model.Alert) ([]AlertGroup, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.logger.Info("starting alert aggregation",
		zap.Int("input_alert_count", len(alerts)),
		zap.Duration("window_duration", s.windowDuration),
		zap.Int("escalation_threshold", s.escalationThreshold),
	)

	if len(alerts) == 0 {
		s.metrics.Record(0, nil)
		metrics.RecordAggregation(0, 0)
		return nil, nil
	}

	// Step 0 – deduplicate incoming batch internally by fingerprint.
	batchDeduped := s.deduplicateByFingerprint(alerts)

	// Step 1 – cross-request sliding-window deduplication & active-window merge.
	combined, freshFPs := s.ingestIntoWindow(batchDeduped)
	if len(freshFPs) == 0 {
		s.logger.Debug("all incoming alerts suppressed by cross-request sliding window",
			zap.Int("input_count", len(alerts)),
		)
		s.metrics.Record(len(alerts), nil)
		metrics.RecordAggregation(len(alerts), 0)
		return nil, nil
	}

	// Step 2 – sort combined alerts deterministically by start time.
	sortAlertsDeterministically(combined)

	// Step 3 – Pass 1 grouping (pod/node/namespace or non-K8s alertname+core labels).
	buckets := s.groupByCompositeKey(combined)

	// Step 4 – merge overlapping sliding windows inside each Pass 1 bucket.
	groups := s.mergeOverlappingWindows(buckets)

	// Step 5 – Pass 2 topological roll-up (same_node, then same_namespace) so
	// multi-pod storms on a single node or namespace are correlated end-to-end.
	groups = s.mergeTopologicalGroups(groups)

	// Step 6 – retain only groups touched by at least one fresh alert from this call.
	groups = filterGroupsWithFreshAlerts(groups, freshFPs)

	// Step 7 – finalize each group deterministically (alerts order, pattern, severity, ID).
	for i := range groups {
		sortAlertsDeterministically(groups[i].Alerts)
		groups[i].StartTime, groups[i].EndTime = computeTimeSpan(groups[i].Alerts)
		groups[i].Pattern = s.detectPattern(groups[i].Alerts)
		groups[i].Severity = s.calculateSeverity(groups[i].Alerts)
		groups[i].Count = len(groups[i].Alerts)
		groups[i].GroupID = s.generateGroupID(groups[i])
	}

	// Step 8 – sort output groups deterministically by StartTime, then GroupID.
	sort.Slice(groups, func(i, j int) bool {
		if !groups[i].StartTime.Equal(groups[j].StartTime) {
			return groups[i].StartTime.Before(groups[j].StartTime)
		}
		return groups[i].GroupID < groups[j].GroupID
	})

	// Update internal and Prometheus metrics.
	s.metrics.Record(len(alerts), groups)
	metrics.RecordAggregation(len(alerts), len(groups))

	s.logger.Info("alert aggregation complete",
		zap.Int("input_alerts", len(alerts)),
		zap.Int("output_groups", len(groups)),
		zap.Float64("reduction_ratio", s.metrics.ReductionRatio()),
	)

	return groups, nil
}

// ---------------------------------------------------------------------------
// Step 0 & 1: Deduplication and cross-request sliding-window buffer
// ---------------------------------------------------------------------------

func alertFingerprint(a model.Alert) string {
	if a.Fingerprint != "" {
		return a.Fingerprint
	}
	return fallbackFingerprint(a)
}

func (s *SlidingWindowAggregator) deduplicateByFingerprint(alerts []model.Alert) []model.Alert {
	seen := make(map[string]struct{}, len(alerts))
	out := make([]model.Alert, 0, len(alerts))
	for _, a := range alerts {
		fp := alertFingerprint(a)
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

// ingestIntoWindow synchronizes incoming alerts with the cross-request sliding
// window buffer under s.mu. It evicts expired entries, suppresses duplicates
// already seen within windowDuration, returns the active working set plus the
// set of newly observed fingerprints, and enforces maxBufferSize.
func (s *SlidingWindowAggregator) ingestIntoWindow(incoming []model.Alert) ([]model.Alert, map[string]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock()

	var latestIncoming time.Time
	for _, a := range incoming {
		if a.StartsAt.After(latestIncoming) {
			latestIncoming = a.StartsAt
		}
	}

	// Evict entries whose observation age or event-time distance exceeds windowDuration.
	if len(s.buffer) > 0 {
		kept := s.buffer[:0]
		for _, entry := range s.buffer {
			expiredByWall := now.Sub(entry.observedAt) > s.windowDuration
			expiredByEvent := !latestIncoming.IsZero() && !entry.alert.StartsAt.IsZero() &&
				latestIncoming.Sub(entry.alert.StartsAt) > s.windowDuration
			if expiredByWall || expiredByEvent {
				delete(s.seen, entry.fp)
				continue
			}
			kept = append(kept, entry)
		}
		s.buffer = kept
	}

	freshFPs := make(map[string]struct{}, len(incoming))
	freshAlerts := make([]model.Alert, 0, len(incoming))
	for _, a := range incoming {
		fp := alertFingerprint(a)
		if _, exists := s.seen[fp]; exists {
			continue
		}
		freshFPs[fp] = struct{}{}
		freshAlerts = append(freshAlerts, a)
	}

	if len(freshAlerts) == 0 {
		return nil, freshFPs
	}

	// Combine active buffered alerts with the newly received alerts so
	// consecutive webhook bursts within the window correlate into one storm.
	combined := make([]model.Alert, 0, len(s.buffer)+len(freshAlerts))
	for _, entry := range s.buffer {
		combined = append(combined, entry.alert)
	}
	combined = append(combined, freshAlerts...)

	// Record fresh alerts in the cross-request buffer.
	for _, a := range freshAlerts {
		fp := alertFingerprint(a)
		s.seen[fp] = now
		s.buffer = append(s.buffer, bufferedAlert{
			alert:      a,
			fp:         fp,
			observedAt: now,
		})
	}

	// Enforce bounded buffer size by evicting oldest entries first.
	if len(s.buffer) > s.maxBufferSize {
		excess := len(s.buffer) - s.maxBufferSize
		for i := 0; i < excess; i++ {
			delete(s.seen, s.buffer[i].fp)
		}
		s.buffer = append([]bufferedAlert(nil), s.buffer[excess:]...)
	}

	return combined, freshFPs
}

// fallbackFingerprint produces a deterministic fingerprint when none is set.
func fallbackFingerprint(a model.Alert) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s", a.AlertName, a.Namespace, a.Pod, a.Node, a.StartsAt.Format(time.RFC3339Nano))
	if a.Namespace == "" && a.Pod == "" && a.Node == "" && len(a.Labels) > 0 {
		fmt.Fprintf(h, "|%s", nonK8sCoreLabelSignature(a.Labels))
	}
	return fmt.Sprintf("%x", h.Sum(nil))[:16]
}

// ---------------------------------------------------------------------------
// Step 2: Hierarchical Composite-Key Grouping
// ---------------------------------------------------------------------------

// compositeKey returns a Pass 1 grouping key for an alert:
//   - Kubernetes pod alert:       "pod|<namespace>|<pod>"
//   - Kubernetes node alert:      "node|<namespace>|<node>"
//   - Kubernetes namespace alert: "ns|<namespace>|<alertname>"
//   - Non-K8s alert:              "ext|<alertname>|<core_labels>"
//
// Pod alerts intentionally omit alertname so different symptoms on the same
// pod (e.g., HighCPU + HighMemory) correlate into same_pod / cascade groups.
// Non-K8s alerts group by alertname + core identifying labels so unrelated
// alerts without K8s metadata never collapse into "|".
func compositeKey(a model.Alert) string {
	switch {
	case a.Pod != "":
		return fmt.Sprintf("pod|%s|%s", a.Namespace, a.Pod)
	case a.Node != "":
		return fmt.Sprintf("node|%s|%s", a.Namespace, a.Node)
	case a.Namespace != "":
		return fmt.Sprintf("ns|%s|%s", a.Namespace, a.AlertName)
	default:
		sig := nonK8sCoreLabelSignature(a.Labels)
		return fmt.Sprintf("ext|%s|%s", a.AlertName, sig)
	}
}

func nonK8sCoreLabelSignature(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	var parts []string
	for _, k := range coreNonK8sLabels {
		if v := strings.TrimSpace(labels[k]); v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, ",")
	}

	// Fallback: use all non-volatile labels in sorted order.
	keys := make([]string, 0, len(labels))
	for k := range labels {
		if k == "alertname" || k == "severity" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if v := strings.TrimSpace(labels[k]); v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	return strings.Join(parts, ",")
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
// Step 3: Merge overlapping sliding time windows
// ---------------------------------------------------------------------------

func (s *SlidingWindowAggregator) mergeOverlappingWindows(buckets map[string][]model.Alert) []AlertGroup {
	// Iterate bucket keys in sorted order for deterministic processing.
	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var groups []AlertGroup

	for _, key := range keys {
		bucket := buckets[key]
		sortAlertsDeterministically(bucket)

		var current *AlertGroup
		for _, a := range bucket {
			alertEnd := effectiveEndTime(a)
			if current == nil {
				current = &AlertGroup{
					Alerts:    []model.Alert{a},
					StartTime: a.StartsAt,
					EndTime:   alertEnd,
				}
				continue
			}

			// Sliding window boundary advances with the latest alert in the group.
			windowEnd := current.EndTime.Add(s.windowDuration)
			if a.StartsAt.Before(windowEnd) || a.StartsAt.Equal(windowEnd) {
				current.Alerts = append(current.Alerts, a)
				if alertEnd.After(current.EndTime) {
					current.EndTime = alertEnd
				}
			} else {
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

// mergeTopologicalGroups performs Pass 2 topological roll-up across groups
// that share the same symptom (single AlertName) and overlapping time windows:
//  1. Same-Node roll-up: multiple pods on the same node firing the same alert
//  2. Same-Namespace roll-up: multiple pods/nodes in the same namespace firing the same alert
func (s *SlidingWindowAggregator) mergeTopologicalGroups(groups []AlertGroup) []AlertGroup {
	if len(groups) < 2 {
		return groups
	}

	// Stage 1: Same-Node roll-up (shared AlertName + shared non-empty Node).
	groups = s.rollUpByKey(groups, func(g AlertGroup) (string, bool) {
		alertName, ok := singleAlertName(g.Alerts)
		if !ok {
			return "", false
		}
		node, ok := singleNonEmptyValue(g.Alerts, func(a model.Alert) string { return a.Node })
		if !ok {
			return "", false
		}
		return "node|" + alertName + "|" + node, true
	})

	// Stage 2: Same-Namespace roll-up (shared AlertName + shared non-empty Namespace).
	groups = s.rollUpByKey(groups, func(g AlertGroup) (string, bool) {
		alertName, ok := singleAlertName(g.Alerts)
		if !ok {
			return "", false
		}
		ns, ok := singleNonEmptyValue(g.Alerts, func(a model.Alert) string { return a.Namespace })
		if !ok {
			return "", false
		}
		return "ns|" + alertName + "|" + ns, true
	})

	return groups
}

func (s *SlidingWindowAggregator) rollUpByKey(groups []AlertGroup, keyFn func(AlertGroup) (string, bool)) []AlertGroup {
	var passthrough []AlertGroup
	byKey := make(map[string][]AlertGroup)

	for _, g := range groups {
		key, ok := keyFn(g)
		if !ok {
			passthrough = append(passthrough, g)
			continue
		}
		byKey[key] = append(byKey[key], g)
	}

	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	merged := make([]AlertGroup, 0, len(groups))
	merged = append(merged, passthrough...)

	for _, k := range keys {
		candidates := byKey[k]
		sort.Slice(candidates, func(i, j int) bool {
			return candidates[i].StartTime.Before(candidates[j].StartTime)
		})

		var current *AlertGroup
		for _, g := range candidates {
			if current == nil {
				copied := g
				copied.Alerts = append([]model.Alert(nil), g.Alerts...)
				current = &copied
				continue
			}
			if !g.StartTime.After(current.EndTime.Add(s.windowDuration)) {
				current.Alerts = append(current.Alerts, g.Alerts...)
				if g.StartTime.Before(current.StartTime) {
					current.StartTime = g.StartTime
				}
				if g.EndTime.After(current.EndTime) {
					current.EndTime = g.EndTime
				}
			} else {
				merged = append(merged, *current)
				copied := g
				copied.Alerts = append([]model.Alert(nil), g.Alerts...)
				current = &copied
			}
		}
		if current != nil {
			merged = append(merged, *current)
		}
	}

	return merged
}

func singleAlertName(alerts []model.Alert) (string, bool) {
	return singleNonEmptyValue(alerts, func(a model.Alert) string { return a.AlertName })
}

func singleNonEmptyValue(alerts []model.Alert, extractor func(model.Alert) string) (string, bool) {
	if len(alerts) == 0 {
		return "", false
	}
	val := extractor(alerts[0])
	if val == "" {
		return "", false
	}
	for _, a := range alerts[1:] {
		if extractor(a) != val {
			return "", false
		}
	}
	return val, true
}

func filterGroupsWithFreshAlerts(groups []AlertGroup, freshFPs map[string]struct{}) []AlertGroup {
	out := make([]AlertGroup, 0, len(groups))
	for _, g := range groups {
		for _, a := range g.Alerts {
			if _, ok := freshFPs[alertFingerprint(a)]; ok {
				out = append(out, g)
				break
			}
		}
	}
	return out
}

func sortAlertsDeterministically(alerts []model.Alert) {
	sort.Slice(alerts, func(i, j int) bool {
		if !alerts[i].StartsAt.Equal(alerts[j].StartsAt) {
			return alerts[i].StartsAt.Before(alerts[j].StartsAt)
		}
		fi, fj := alertFingerprint(alerts[i]), alertFingerprint(alerts[j])
		if fi != fj {
			return fi < fj
		}
		return alerts[i].AlertName < alerts[j].AlertName
	})
}

func computeTimeSpan(alerts []model.Alert) (time.Time, time.Time) {
	if len(alerts) == 0 {
		return time.Time{}, time.Time{}
	}
	start := alerts[0].StartsAt
	end := effectiveEndTime(alerts[0])
	for _, a := range alerts[1:] {
		if a.StartsAt.Before(start) {
			start = a.StartsAt
		}
		if e := effectiveEndTime(a); e.After(end) {
			end = e
		}
	}
	return start, end
}

// effectiveEndTime returns the alert's EndsAt if set, otherwise StartsAt.
func effectiveEndTime(a model.Alert) time.Time {
	if !a.EndsAt.IsZero() {
		return a.EndsAt
	}
	return a.StartsAt
}

// ---------------------------------------------------------------------------
// Step 4: Pattern detection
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
// "depends_on"/"caused_by" or by detecting 3+ distinct alert names arriving in
// strict temporal order on a shared resource.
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

	for i := 1; i < len(sorted); i++ {
		if !sorted[i].StartsAt.After(sorted[i-1].StartsAt) {
			return false
		}
	}

	sharedPod := hasSharedValue(sorted, func(a model.Alert) string { return a.Pod })
	sharedNode := hasSharedValue(sorted, func(a model.Alert) string { return a.Node })
	sharedNamespace := hasSharedValue(sorted, func(a model.Alert) string { return a.Namespace })

	return sharedPod || sharedNode || sharedNamespace
}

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
// Step 5: Severity calculation and escalation
// ---------------------------------------------------------------------------

var severityRank = map[string]int{
	"info":     0,
	"warning":  1,
	"critical": 2,
}

// calculateSeverity returns the maximum severity of the alerts in the group.
// If the group contains at least s.escalationThreshold alerts, the severity is
// automatically escalated to "critical".
func (s *SlidingWindowAggregator) calculateSeverity(alerts []model.Alert) string {
	maxRank := -1
	maxSeverity := "info"

	for _, a := range alerts {
		rank, ok := severityRank[a.Severity]
		if !ok {
			rank = 0
		}
		if rank > maxRank {
			maxRank = rank
			maxSeverity = a.Severity
		}
	}

	threshold := s.escalationThreshold
	if threshold < 1 {
		threshold = DefaultEscalationThreshold
	}

	if len(alerts) >= threshold {
		if maxSeverity != "critical" {
			s.logger.Info("severity escalated to critical",
				zap.Int("alert_count", len(alerts)),
				zap.String("original_severity", maxSeverity),
				zap.Int("threshold", threshold),
			)
		}
		return "critical"
	}

	return maxSeverity
}

// ---------------------------------------------------------------------------
// Step 6: Group ID generation
// ---------------------------------------------------------------------------

func (s *SlidingWindowAggregator) generateGroupID(g AlertGroup) string {
	h := sha256.New()
	for _, a := range g.Alerts {
		fmt.Fprint(h, alertFingerprint(a))
	}
	return fmt.Sprintf("agg-%x", h.Sum(nil))[:16]
}
