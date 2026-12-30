package aggregator

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/model"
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
		AlertName:   name,
		Namespace:   namespace,
		Pod:         pod,
		Node:        node,
		Severity:    severity,
		Status:      "firing",
		StartsAt:    startsAt,
		EndsAt:      time.Time{},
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

// ---------------------------------------------------------------------------
// Slice 2: End-to-end topological patterns, non-K8s bucketing, determinism,
// configurable escalation threshold, and cross-request sliding window
// ---------------------------------------------------------------------------

func TestAggregate_EndToEnd_SameNodePattern(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	// Multiple pods on the same node firing the same alertname must roll up to same_node.
	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighCPU", "default", "pod-2", "node-1", "warning", now.Add(30*time.Second)),
		makeAlert("HighCPU", "default", "pod-3", "node-1", "warning", now.Add(60*time.Second)),
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	require.Len(t, groups, 1)
	assert.Equal(t, PatternSameNode, groups[0].Pattern)
	assert.Equal(t, 3, groups[0].Count)
	assert.Equal(t, "critical", groups[0].Severity)
}

func TestAggregate_EndToEnd_SameNamespacePattern(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	// Multiple pods on different nodes in the same namespace firing the same alertname
	// must roll up to same_namespace.
	alerts := []model.Alert{
		makeAlert("HighLatency", "payments", "pod-1", "node-1", "warning", now),
		makeAlert("HighLatency", "payments", "pod-2", "node-2", "warning", now.Add(time.Minute)),
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	require.Len(t, groups, 1)
	assert.Equal(t, PatternSameNamespace, groups[0].Pattern)
	assert.Equal(t, 2, groups[0].Count)
}

func TestAggregate_NonK8sAlertsDoNotCollapseIntoEmptyKey(t *testing.T) {
	agg := newTestAggregator(t)
	now := time.Now()

	alerts := []model.Alert{
		{
			AlertName:   "MySQLSlowQuery",
			Severity:    "warning",
			Status:      "firing",
			StartsAt:    now,
			Fingerprint: "nonk8s-mysql-1",
			Labels:      map[string]string{"alertname": "MySQLSlowQuery", "service": "billing-db"},
		},
		{
			AlertName:   "Nginx5xxSpike",
			Severity:    "critical",
			Status:      "firing",
			StartsAt:    now.Add(10 * time.Second),
			Fingerprint: "nonk8s-nginx-1",
			Labels:      map[string]string{"alertname": "Nginx5xxSpike", "service": "edge-gateway"},
		},
		{
			AlertName:   "MySQLSlowQuery",
			Severity:    "warning",
			Status:      "firing",
			StartsAt:    now.Add(20 * time.Second),
			Fingerprint: "nonk8s-mysql-2",
			Labels:      map[string]string{"alertname": "MySQLSlowQuery", "service": "billing-db"},
		},
	}

	groups, err := agg.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	require.Len(t, groups, 2, "distinct non-K8s alerts must not collapse into a single bucket")

	counts := map[string]int{}
	for _, g := range groups {
		counts[g.Alerts[0].AlertName] = g.Count
	}
	assert.Equal(t, 2, counts["MySQLSlowQuery"])
	assert.Equal(t, 1, counts["Nginx5xxSpike"])
}

func TestAggregate_DeterministicOrdering(t *testing.T) {
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	makeInput := func() []model.Alert {
		return []model.Alert{
			makeAlert("AlertC", "ns-3", "pod-c", "node-3", "warning", base.Add(2*time.Minute)),
			makeAlert("AlertA", "ns-1", "pod-a", "node-1", "warning", base),
			makeAlert("AlertB", "ns-2", "pod-b", "node-2", "warning", base),
		}
	}

	var expectedIDs []string
	for run := 0; run < 15; run++ {
		agg := newTestAggregator(t)
		groups, err := agg.Aggregate(context.Background(), makeInput())
		require.NoError(t, err)
		require.Len(t, groups, 3)

		ids := []string{groups[0].GroupID, groups[1].GroupID, groups[2].GroupID}
		if run == 0 {
			expectedIDs = ids
		} else {
			assert.Equal(t, expectedIDs, ids, "group order must be deterministic across runs")
		}
	}
}

func TestAggregate_ConfigurableEscalationThreshold(t *testing.T) {
	now := time.Now()
	alerts := []model.Alert{
		makeAlert("HighCPU", "default", "pod-1", "node-1", "warning", now),
		makeAlert("HighMemory", "default", "pod-1", "node-1", "warning", now.Add(time.Minute)),
	}

	// Threshold 2 escalates 2 warning alerts to critical.
	aggLow := NewSlidingWindowAggregatorWithOptions(5*time.Minute, zap.NewNop(), WithEscalationThreshold(2))
	gLow, err := aggLow.Aggregate(context.Background(), alerts)
	require.NoError(t, err)
	require.Len(t, gLow, 1)
	assert.Equal(t, "critical", gLow[0].Severity)

	// Threshold 5 keeps 3 warning alerts at warning.
	alerts3 := append(alerts, makeAlert("DiskIO", "default", "pod-1", "node-1", "warning", now.Add(2*time.Minute)))
	aggHigh := NewSlidingWindowAggregatorWithOptions(5*time.Minute, zap.NewNop(), WithEscalationThreshold(5))
	gHigh, err := aggHigh.Aggregate(context.Background(), alerts3)
	require.NoError(t, err)
	require.Len(t, gHigh, 1)
	assert.Equal(t, "warning", gHigh[0].Severity)
}

func TestAggregate_CrossRequestSlidingWindowDedupAndCorrelation(t *testing.T) {
	currentTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	agg := NewSlidingWindowAggregatorWithOptions(
		5*time.Minute,
		zap.NewNop(),
		WithClock(func() time.Time { return currentTime }),
		WithMaxBufferSize(100),
	)

	// Request 1: first pod fires HighCPU on node-1.
	a1 := makeAlert("HighCPU", "prod", "pod-1", "node-1", "warning", currentTime)
	g1, err := agg.Aggregate(context.Background(), []model.Alert{a1})
	require.NoError(t, err)
	require.Len(t, g1, 1)
	assert.Equal(t, 1, g1[0].Count)

	// Request 2 (1m later): exact duplicate of a1 is suppressed by sliding window.
	currentTime = currentTime.Add(time.Minute)
	g2, err := agg.Aggregate(context.Background(), []model.Alert{a1})
	require.NoError(t, err)
	assert.Empty(t, g2, "duplicate alert within sliding window must be suppressed")

	// Request 3 (2m later): second pod on same node correlates with buffered a1.
	currentTime = currentTime.Add(time.Minute)
	a2 := makeAlert("HighCPU", "prod", "pod-2", "node-1", "warning", currentTime)
	g3, err := agg.Aggregate(context.Background(), []model.Alert{a2})
	require.NoError(t, err)
	require.Len(t, g3, 1)
	assert.Equal(t, PatternSameNode, g3[0].Pattern)
	assert.Equal(t, 2, g3[0].Count)

	// Request 4 (after window expires): a1 is accepted again as a fresh alert.
	currentTime = currentTime.Add(10 * time.Minute)
	a1Later := makeAlert("HighCPU", "prod", "pod-1", "node-1", "warning", currentTime)
	g4, err := agg.Aggregate(context.Background(), []model.Alert{a1Later})
	require.NoError(t, err)
	require.Len(t, g4, 1)
	assert.Equal(t, 1, g4[0].Count)
}

func TestAggregate_ConcurrentAccessRaceSafe(t *testing.T) {
	agg := NewSlidingWindowAggregatorWithOptions(5*time.Minute, zap.NewNop(), WithMaxBufferSize(50))
	base := time.Now()

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				a := makeAlert("HighCPU", "prod", fmt.Sprintf("pod-%d-%d", worker, i), "node-1", "warning", base.Add(time.Duration(i)*time.Second))
				_, err := agg.Aggregate(context.Background(), []model.Alert{a})
				assert.NoError(t, err)
			}
		}(w)
	}
	wg.Wait()
}
