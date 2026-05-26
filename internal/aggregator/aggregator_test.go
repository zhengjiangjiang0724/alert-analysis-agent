package aggregator

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/model"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func newTestAggregator(t *testing.T) *SlidingWindowAggregator {
	t.Helper()
	logger := zap.NewNop()
	return NewSlidingWindowAggregator(5*time.Minute, logger)
}

func makeAlert(name, namespace, pod, node, severity string, startsAt time.Time) model.Alert {
	return model.Alert{
		AlertName:  name,
		Namespace:  namespace,
		Pod:        pod,
		Node:       node,
		Severity:   severity,
		Status:     "firing",
		StartsAt:   startsAt,
		EndsAt:     time.Time{},
		Fingerprint: name + "|" + namespace + "|" + pod + "|" + node + "|" + startsAt.Format(time.RFC3339),
		Labels: map[string]string{
			"alertname": name,
			"namespace": namespace,
			"pod":       pod,
			"node":      node,
			"severity":  severity,
		},
	}
}

// ---------------------------------------------------------------------------
// Constructor tests
// ---------------------------------------------------------------------------

func TestNewSlidingWindowAggregator_Defaults(t *testing.T) {
	agg := NewSlidingWindowAggregator(0, nil)
	assert.NotNil(t, agg)
	assert.Equal(t, DefaultWindowDuration, agg.windowDuration)
	assert.NotNil(t, agg.logger)
	assert.NotNil(t, agg.metrics)
}

func TestNewSlidingWindowAggregator_CustomWindow(t *testing.T) {
	agg := NewSlidingWindowAggregator(10*time.Minute, zap.NewNop())
	assert.Equal(t, 10*time.Minute, agg.windowDuration)
}

// ---------------------------------------------------------------------------
// Deduplication tests
// ---------------------------------------------------------------------------

func TestAggregate_Deduplication(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now), // duplicate
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now), // duplicate
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	assert.Len(t, groups, 1)
	assert.Equal(t, 1, groups[0].Count)
}

// ---------------------------------------------------------------------------
// Basic grouping tests
// ---------------------------------------------------------------------------

func TestAggregate_SingleAlert(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	assert.Len(t, groups, 1)
	assert.Equal(t, "warning", groups[0].Severity)
	assert.Equal(t, PatternNone, groups[0].Pattern)
}

func TestAggregate_EmptyInput(t *testing.T) {
	agg := newTestAggregator(t)

	groups, err := agg.Aggregate(context.Background(), nil)
	require.NoError(t, err)
	assert.Empty(t, groups)
}

func TestAggregate_DifferentAlertsDifferentGroups(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighMemory", "default", "pod-2", "node-1", "warning", now),
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	assert.Len(t, groups, 2)
}

// ---------------------------------------------------------------------------
// Sliding window tests
// ---------------------------------------------------------------------------

func TestAggregate_SlidingWindow_Overlap(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	// Two alerts from the same composite key within the window.
	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now.Add(2*time.Minute)),
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	assert.Len(t, groups, 1)
	assert.Equal(t, 2, groups[0].Count)
}

func TestAggregate_SlidingWindow_NoOverlap(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	// Two alerts from the same composite key but outside the window.
	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now.Add(10*time.Minute)),
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	assert.Len(t, groups, 2)
}

// ---------------------------------------------------------------------------
// Pattern detection tests
// ---------------------------------------------------------------------------

func TestDetectPattern_SamePod(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighMemory", "default", "pod-1", "node-1", "warning", now.Add(time.Minute)),
	}

	pattern := agg.detectPattern(alerts)
	assert.Equal(t, PatternSamePod, pattern)
}

func TestDetectPattern_SameNode(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighCPU", "default", "pod-2", "node-1", "warning", now.Add(time.Minute)),
	}

	pattern := agg.detectPattern(alerts)
	assert.Equal(t, PatternSameNode, pattern)
}

func TestDetectPattern_SameNamespace(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighCPU", "default", "pod-2", "node-2", "warning", now.Add(time.Minute)),
	}

	pattern := agg.detectPattern(alerts)
	assert.Equal(t, PatternSameNamespace, pattern)
}

func TestDetectPattern_Cascade_WithLabels(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		{
			AlertName:   "DiskFull",
			Namespace:   "default",
			Pod:         "pod-1",
			Node:        "node-1",
			Severity:    "warning",
			StartsAt:    now,
			Labels:      map[string]string{"alertname": "DiskFull", "namespace": "default", "pod": "pod-1", "node": "node-1"},
			Fingerprint: "a1",
		},
		{
			AlertName:   "PodCrashLoop",
			Namespace:   "default",
			Pod:         "pod-1",
			Node:        "node-1",
			Severity:    "critical",
			StartsAt:    now.Add(time.Minute),
			Labels:      map[string]string{"alertname": "PodCrashLoop", "namespace": "default", "pod": "pod-1", "node": "node-1", "depends_on": "DiskFull"},
			Fingerprint: "a2",
		},
	}

	pattern := agg.detectPattern(alerts)
	assert.Equal(t, PatternCascade, pattern)
}

func TestDetectPattern_Cascade_Heuristic(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	// Different alert names, strict temporal order, shared pod.
	alerts := []model.Alert{
		makeAlert("DiskFull", "default", "pod-1", "node-1", "warning", now),
		makeAlert("PodOOMKill", "default", "pod-1", "node-1", "warning", now.Add(time.Minute)),
		makeAlert("PodCrashLoop", "default", "pod-1", "node-1", "critical", now.Add(2*time.Minute)),
	}

	pattern := agg.detectPattern(alerts)
	assert.Equal(t, PatternCascade, pattern)
}

func TestDetectPattern_SingleAlert(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
	}

	pattern := agg.detectPattern(alerts)
	assert.Equal(t, PatternNone, pattern)
}

// ---------------------------------------------------------------------------
// Severity escalation tests
// ---------------------------------------------------------------------------

func TestCalculateSeverity_MaxSeverity(t *testing.T) {
	agg := newTestAggregator(t)

	alerts := []model.Alert{
		{Severity: "warning"},
		{Severity: "info"},
	}

	severity := agg.calculateSeverity(alerts)
	assert.Equal(t, "warning", severity)
}

func TestCalculateSeverity_Escalation(t *testing.T) {
	agg := newTestAggregator(t)

	alerts := []model.Alert{
		{Severity: "warning"},
		{Severity: "warning"},
		{Severity: "warning"},
	}

	severity := agg.calculateSeverity(alerts)
	assert.Equal(t, "critical", severity)
}

func TestCalculateSeverity_AlreadyCritical(t *testing.T) {
	agg := newTestAggregator(t)

	alerts := []model.Alert{
		{Severity: "critical"},
		{Severity: "warning"},
		{Severity: "info"},
	}

	severity := agg.calculateSeverity(alerts)
	assert.Equal(t, "critical", severity)
}

func TestCalculateSeverity_BelowThreshold(t *testing.T) {
	agg := newTestAggregator(t)

	alerts := []model.Alert{
		{Severity: "warning"},
		{Severity: "info"},
	}

	severity := agg.calculateSeverity(alerts)
	assert.Equal(t, "warning", severity)
}

// ---------------------------------------------------------------------------
// Metrics tests
// ---------------------------------------------------------------------------

func TestMetrics_RecordAndQuery(t *testing.T) {
	m := NewMetrics()

	groups := []AlertGroup{
		{Pattern: PatternSamePod, Severity: "critical", Count: 3},
		{Pattern: PatternSameNode, Severity: "warning", Count: 2},
	}

	m.Record(10, groups)

	assert.Equal(t, 2, m.GroupCount())
	assert.InDelta(t, 0.2, m.ReductionRatio(), 0.01)
	assert.Equal(t, int64(10), m.TotalAlertCount())
	assert.Equal(t, int64(2), m.TotalGroupCount())

	patterns := m.PatternDistribution()
	assert.Equal(t, 1, patterns[PatternSamePod])
	assert.Equal(t, 1, patterns[PatternSameNode])
}

func TestMetrics_Reset(t *testing.T) {
	m := NewMetrics()
	m.Record(5, []AlertGroup{{Pattern: "none", Severity: "info"}})
	m.Reset()

	assert.Equal(t, 0, m.GroupCount())
	assert.Equal(t, int64(0), m.TotalAlertCount())
}

// ---------------------------------------------------------------------------
// Integration / full-pipeline tests
// ---------------------------------------------------------------------------

func TestAggregate_StormDetection(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	// Simulate an alert storm: 5 alerts from the same pod within 5 minutes.
	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighMemory", "default", "pod-1", "node-1", "warning", now.Add(time.Minute)),
		makeAlert("DiskPressure", "default", "pod-1", "node-1", "warning", now.Add(2*time.Minute)),
		makeAlert("NetworkErrors", "default", "pod-1", "node-1", "warning", now.Add(3*time.Minute)),
		makeAlert("HighLoad", "default", "pod-1", "node-1", "warning", now.Add(4*time.Minute)),
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)

	// All 5 alerts should be in one group (same pod, within window).
	assert.Len(t, groups, 1)
	assert.Equal(t, 5, groups[0].Count)
	assert.Equal(t, PatternCascade, groups[0].Pattern) // different alert names, temporal order
	assert.Equal(t, "critical", groups[0].Severity)    // escalated: 5 >= 3

	// Check metrics.
	assert.Equal(t, 1, agg.Metrics().GroupCount())
	assert.InDelta(t, 0.2, agg.Metrics().ReductionRatio(), 0.01)
}

func TestAggregate_MultipleGroups(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		// Group 1: pod-1 alerts
		makeAlert("HighCPU", "ns-a", "pod-1", "node-1", "warning", now),
		makeAlert("HighMemory", "ns-a", "pod-1", "node-1", "warning", now.Add(time.Minute)),

		// Group 2: pod-2 alerts (different pod)
		makeAlert("DiskFull", "ns-b", "pod-2", "node-2", "critical", now),

		// Group 3: same alertname/pod but outside window
		makeAlert("HighCPU", "ns-a", "pod-1", "node-1", "warning", now.Add(10*time.Minute)),
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	assert.Len(t, groups, 3)
}

func TestAggregate_ContextCancelled(t *testing.T) {
	agg := newTestAggregator(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	_, err := agg.Aggregate(ctx, nil)
	assert.Error(t, err)
}

// ---------------------------------------------------------------------------
// Interface compliance
// ---------------------------------------------------------------------------

func TestSlidingWindowAggregator_ImplementsAggregator(t *testing.T) {
	var _ Aggregator = (*SlidingWindowAggregator)(nil)
}
