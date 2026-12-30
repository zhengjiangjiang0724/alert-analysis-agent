# Alert Aggregator

The `aggregator` package identifies alert storms and groups related alerts to reduce noise in alert notifications.

## Overview

The `SlidingWindowAggregator` implements a sophisticated alert aggregation algorithm that:

1. **Deduplicates** alerts by fingerprint
2. **Groups** alerts by similarity (namespace + pod/node)
3. **Merges** groups with overlapping time windows
4. **Detects patterns** in alert correlations
5. **Escalates severity** when alert storms are detected

## Core Types

### AlertGroup

Represents a set of correlated alerts:

```go
type AlertGroup struct {
    GroupID   string         // Unique identifier for the group
    Alerts    []model.Alert  // Alerts in this group
    Pattern   string         // Detected pattern (see below)
    StartTime time.Time      // Earliest alert start time
    EndTime   time.Time      // Latest alert end time
    Count     int            // Number of alerts in group
    Severity  string         // Group severity (may be escalated)
}
```

### Aggregator Interface

```go
type Aggregator interface {
    Aggregate(ctx context.Context, alerts []model.Alert) ([]AlertGroup, error)
}
```

## Usage

```go
import (
    "context"
    "time"
    "go.uber.org/zap"
    "github.com/zhengjiangjiang0724/alert-analysis-agent/internal/aggregator"
)

// Create aggregator with 5-minute sliding window
logger := zap.NewProduction()
agg := aggregator.NewSlidingWindowAggregator(5*time.Minute, logger)

// Aggregate alerts
groups, err := agg.Aggregate(context.Background(), alerts)
if err != nil {
    log.Fatal(err)
}

// Process groups
for _, group := range groups {
    fmt.Printf("Group %s: %d alerts, pattern=%s, severity=%s\n",
        group.GroupID, group.Count, group.Pattern, group.Severity)
}

// Access metrics
metrics := agg.Metrics()
fmt.Printf("Reduction ratio: %.2f\n", metrics.ReductionRatio())
fmt.Printf("Pattern distribution: %v\n", metrics.PatternDistribution())
```

## Pattern Detection

The aggregator detects the following patterns (in priority order):

1. **cascade**: Alerts appearing in a dependency chain
   - Detected via `depends_on` or `caused_by` labels
   - Or heuristically: 3+ different alert names in strict temporal order with shared resources

2. **same_pod**: Multiple alerts from the same pod
   - All alerts share the same non-empty pod identifier

3. **same_node**: Alerts from pods on the same node
   - All alerts share the same non-empty node identifier

4. **same_namespace**: Alerts across pods in the same namespace
   - All alerts share the same namespace but differ on pod/node

5. **none**: No specific pattern detected

## Severity Escalation

The aggregator automatically escalates group severity when:
- A group contains **3 or more alerts** within the sliding window
- The group severity is escalated to **"critical"** regardless of individual alert severities

This helps surface alert storms that might otherwise be missed.

## Sliding Window

The sliding window duration (default: 5 minutes) controls how alerts are grouped:
- Alerts from the same source (namespace + pod/node) are grouped if they fall within the window
- The window starts from the earliest alert in a potential group
- Subsequent alerts are merged if they start before `window_start + window_duration`

Example with 5-minute window:
- Alert A starts at T+0min
- Alert B starts at T+2min → merged with A (within window)
- Alert C starts at T+6min → new group (outside window)

## Metrics

The aggregator tracks comprehensive metrics:

```go
metrics := agg.Metrics()

// Last aggregation run
metrics.GroupCount()           // Number of groups produced
metrics.ReductionRatio()       // output_groups / input_alerts

// Cumulative across all runs
metrics.TotalGroupCount()      // Total groups ever produced
metrics.TotalAlertCount()      // Total alerts ever processed
metrics.CumulativeReductionRatio()

// Distributions
metrics.PatternDistribution()  // Pattern counts from last run
metrics.CumulativePatternDistribution()
metrics.SeverityDistribution() // Severity counts

// Reset
metrics.Reset()
```

## Configuration

### Window Duration

```go
// Use default (5 minutes)
agg := aggregator.NewSlidingWindowAggregator(0, logger)

// Custom window
agg := aggregator.NewSlidingWindowAggregator(10*time.Minute, logger)
```

### Logger

The aggregator uses `go.uber.org/zap` for structured logging:

```go
// Production logger
logger := zap.NewProduction()
agg := aggregator.NewSlidingWindowAggregator(5*time.Minute, logger)

// Development logger (more verbose)
logger := zap.NewDevelopment()
agg := aggregator.NewSlidingWindowAggregator(5*time.Minute, logger)

// No logging
agg := aggregator.NewSlidingWindowAggregator(5*time.Minute, nil)
```

## Algorithm Details

### Step 1: Deduplication

Alerts with identical fingerprints are deduplicated. If an alert lacks a fingerprint, a deterministic one is generated from:
- AlertName
- Namespace
- Pod
- Node
- StartsAt timestamp

### Step 2: Composite Key Grouping

Alerts are grouped by composite key: `(namespace, pod/node)`

This allows alerts with different names but from the same source to be grouped together, enabling detection of pod-level or node-level issues.

### Step 3: Window Merging

Within each bucket, alerts are sorted by start time and greedily merged:
- Start a new group with the first alert
- For each subsequent alert, check if it starts within the window
- If yes, merge into current group
- If no, flush current group and start a new one

### Step 4: Pattern Detection

Each group is analyzed for patterns in priority order:
1. Check for cascade (explicit labels or heuristic)
2. Check for same_pod
3. Check for same_node
4. Check for same_namespace
5. Default to "none"

### Step 5: Severity Calculation

Group severity is determined by:
1. Find maximum severity among all alerts in the group
2. If group has 3+ alerts, escalate to "critical"

## Testing

The package includes comprehensive tests covering:
- Constructor and configuration
- Deduplication
- Sliding window behavior
- Pattern detection
- Severity escalation
- Metrics tracking
- Full integration scenarios

Run tests:
```bash
go test -v ./internal/aggregator/...
```

## Performance Considerations

- **Deduplication**: O(n) using fingerprint map
- **Grouping**: O(n) using composite key map
- **Window merging**: O(n log n) due to sorting
- **Pattern detection**: O(n) per group
- **Overall complexity**: O(n log n) where n is the number of input alerts

The aggregator is designed to handle large alert volumes efficiently.
