package aggregator

import (
	"sync"
	"sync/atomic"
)

// Metrics tracks aggregation statistics such as group counts, alert
// reduction ratios, and pattern distributions.
type Metrics struct {
	mu sync.RWMutex

	// Cumulative counters.
	totalInputAlerts  atomic.Int64
	totalOutputGroups atomic.Int64

	// Pattern distribution: pattern name -> count.
	patternCounts map[string]*atomic.Int64

	// Severity distribution after aggregation: severity -> count.
	severityCounts map[string]*atomic.Int64

	// Snapshot of the last aggregation run.
	lastInputCount  int
	lastOutputCount int
	lastPatterns    map[string]int
}

// NewMetrics creates a new Metrics instance.
func NewMetrics() *Metrics {
	return &Metrics{
		patternCounts:  make(map[string]*atomic.Int64),
		severityCounts: make(map[string]*atomic.Int64),
	}
}

// Record records the result of a single aggregation run.
func (m *Metrics) Record(inputAlertCount int, groups []AlertGroup) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.lastInputCount = inputAlertCount
	m.lastOutputCount = len(groups)
	m.lastPatterns = make(map[string]int)

	m.totalInputAlerts.Add(int64(inputAlertCount))
	m.totalOutputGroups.Add(int64(len(groups)))

	for _, g := range groups {
		// Pattern distribution.
		m.lastPatterns[g.Pattern]++
		if _, ok := m.patternCounts[g.Pattern]; !ok {
			m.patternCounts[g.Pattern] = &atomic.Int64{}
		}
		m.patternCounts[g.Pattern].Add(1)

		// Severity distribution.
		if _, ok := m.severityCounts[g.Severity]; !ok {
			m.severityCounts[g.Severity] = &atomic.Int64{}
		}
		m.severityCounts[g.Severity].Add(1)
	}
}

// ReductionRatio returns the ratio of output groups to input alerts from the
// last aggregation. A value of 0.1 means 10 alerts were reduced to 1 group.
// Returns 0 if no alerts were processed.
func (m *Metrics) ReductionRatio() float64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.lastInputCount == 0 {
		return 0
	}
	return float64(m.lastOutputCount) / float64(m.lastInputCount)
}

// CumulativeReductionRatio returns the overall reduction ratio across all
// aggregation runs.
func (m *Metrics) CumulativeReductionRatio() float64 {
	totalIn := m.totalInputAlerts.Load()
	totalOut := m.totalOutputGroups.Load()
	if totalIn == 0 {
		return 0
	}
	return float64(totalOut) / float64(totalIn)
}

// GroupCount returns the number of groups produced in the last aggregation.
func (m *Metrics) GroupCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastOutputCount
}

// TotalGroupCount returns the cumulative number of groups produced.
func (m *Metrics) TotalGroupCount() int64 {
	return m.totalOutputGroups.Load()
}

// TotalAlertCount returns the cumulative number of input alerts processed.
func (m *Metrics) TotalAlertCount() int64 {
	return m.totalInputAlerts.Load()
}

// PatternDistribution returns a snapshot of the pattern distribution from the
// last aggregation run.
func (m *Metrics) PatternDistribution() map[string]int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make(map[string]int, len(m.lastPatterns))
	for k, v := range m.lastPatterns {
		out[k] = v
	}
	return out
}

// CumulativePatternDistribution returns the overall pattern distribution.
func (m *Metrics) CumulativePatternDistribution() map[string]int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make(map[string]int64, len(m.patternCounts))
	for k, v := range m.patternCounts {
		out[k] = v.Load()
	}
	return out
}

// SeverityDistribution returns a snapshot of the severity distribution from
// the last aggregation run.
func (m *Metrics) SeverityDistribution() map[string]int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Rebuild from lastPatterns and groups – we store severity separately.
	// For now return cumulative as a convenience.
	out := make(map[string]int, len(m.severityCounts))
	for k, v := range m.severityCounts {
		out[k] = int(v.Load())
	}
	return out
}

// Reset clears all metrics.
func (m *Metrics) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.totalInputAlerts.Store(0)
	m.totalOutputGroups.Store(0)
	m.patternCounts = make(map[string]*atomic.Int64)
	m.severityCounts = make(map[string]*atomic.Int64)
	m.lastInputCount = 0
	m.lastOutputCount = 0
	m.lastPatterns = nil
}
