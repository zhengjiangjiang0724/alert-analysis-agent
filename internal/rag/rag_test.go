package rag

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// setupTestDir creates a temporary directory with sample alert JSON and
// incident case Markdown files.
func setupTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	// Historical alert JSON
	alert := map[string]interface{}{
		"alertname": "HighCPUUsage",
		"severity":  "critical",
		"timestamp": "2025-01-15T10:30:00Z",
		"namespace": "production",
		"pod":       "api-server-7d8f9c",
		"resolution": map[string]interface{}{
			"resolution_time": "45m",
			"root_cause":      "memory leak in request handler causing CPU spikes",
			"actions_taken":   []string{"increased memory limits", "deployed hotfix v2.3.1"},
		},
	}
	alertData, _ := json.MarshalIndent(alert, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "high-cpu-usage.json"), alertData, 0644); err != nil {
		t.Fatal(err)
	}

	// Another alert JSON
	alert2 := map[string]interface{}{
		"alertname":  "PodCrashLooping",
		"severity":   "warning",
		"timestamp":  "2025-02-20T14:00:00Z",
		"namespace":  "staging",
		"pod":        "worker-5b6c7d",
		"root_cause": "OOM killed due to insufficient memory limits",
	}
	alertData2, _ := json.MarshalIndent(alert2, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "pod-crash-loop.json"), alertData2, 0644); err != nil {
		t.Fatal(err)
	}

	// Incident case Markdown
	caseMD := `---
title: Database Connection Pool Exhaustion
alertname: HighLatency
severity: critical
timestamp: 2025-03-10T08:15:00Z
resolution_time: 2h
root_cause: Connection pool misconfigured after deployment, max connections exceeded
---

# Database Connection Pool Exhaustion

## Symptoms
- Elevated API latency (>2s p99)
- Connection timeouts from application pods
- Database CPU at 95%

## Timeline
1. 08:15 - Alertmanager fires HighLatency alert
2. 08:30 - On-call engineer acknowledges
3. 09:00 - Identified connection pool exhaustion
4. 10:15 - Rolled back deployment, connections normalised

## Resolution
Increased connection pool max_size from 10 to 50 and added connection
health checks. Deployed fix in v3.1.2.

## Lessons Learned
- Always load-test connection pool changes
- Add connection pool metrics to dashboards
`
	if err := os.WriteFile(filepath.Join(dir, "db-connection-pool.md"), []byte(caseMD), 0644); err != nil {
		t.Fatal(err)
	}

	return dir
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestNewFileRetriever(t *testing.T) {
	dir := setupTestDir(t)

	r, err := NewFileRetriever(dir, nil)
	if err != nil {
		t.Fatalf("NewFileRetriever() error = %v", err)
	}
	if r == nil {
		t.Fatal("NewFileRetriever() returned nil")
	}
}

func TestNewFileRetriever_InvalidDir(t *testing.T) {
	_, err := NewFileRetriever("/nonexistent/path", nil)
	if err == nil {
		t.Fatal("expected error for nonexistent directory")
	}
}

func TestNewFileRetriever_EmptyDir(t *testing.T) {
	_, err := NewFileRetriever("", nil)
	if err == nil {
		t.Fatal("expected error for empty directory path")
	}
}

func TestFileRetriever_Retrieve(t *testing.T) {
	dir := setupTestDir(t)
	r, err := NewFileRetriever(dir, nil)
	if err != nil {
		t.Fatalf("NewFileRetriever() error = %v", err)
	}

	ctx := context.Background()

	tests := []struct {
		name    string
		query   string
		topK    int
		minHits int
	}{
		{
			name:    "search for CPU alerts",
			query:   "HighCPUUsage critical CPU",
			topK:    5,
			minHits: 1,
		},
		{
			name:    "search for database issues",
			query:   "database connection pool latency",
			topK:    5,
			minHits: 1,
		},
		{
			name:    "search for pod crash",
			query:   "PodCrashLooping OOM memory",
			topK:    3,
			minHits: 1,
		},
		{
			name:    "nonsensical query returns few or no results",
			query:   "xyzzy blorp quux",
			topK:    5,
			minHits: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			docs, err := r.Retrieve(ctx, tt.query, tt.topK)
			if err != nil {
				t.Fatalf("Retrieve() error = %v", err)
			}
			if len(docs) < tt.minHits {
				t.Errorf("Retrieve() returned %d docs, want at least %d", len(docs), tt.minHits)
			}
			if len(docs) > tt.topK {
				t.Errorf("Retrieve() returned %d docs, exceeds topK=%d", len(docs), tt.topK)
			}

			// Verify sorting (descending score).
			for i := 1; i < len(docs); i++ {
				if docs[i].Score > docs[i-1].Score {
					t.Errorf("docs not sorted: docs[%d].Score=%.4f > docs[%d].Score=%.4f",
						i, docs[i].Score, i-1, docs[i-1].Score)
				}
			}
		})
	}
}

func TestFileRetriever_Retrieve_MetadataKeys(t *testing.T) {
	dir := setupTestDir(t)
	r, err := NewFileRetriever(dir, nil)
	if err != nil {
		t.Fatalf("NewFileRetriever() error = %v", err)
	}

	ctx := context.Background()
	docs, err := r.Retrieve(ctx, "HighCPUUsage", 5)
	if err != nil {
		t.Fatalf("Retrieve() error = %v", err)
	}

	if len(docs) == 0 {
		t.Fatal("expected at least one result")
	}

	// Verify that standard metadata keys are present (even if empty).
	requiredKeys := []string{"alertname", "severity", "timestamp", "resolution_time", "root_cause"}
	for _, doc := range docs {
		for _, key := range requiredKeys {
			if _, ok := doc.Metadata[key]; !ok {
				t.Errorf("doc %q missing metadata key %q", doc.ID, key)
			}
		}
	}
}

func TestFileRetriever_Retrieve_EmptyQuery(t *testing.T) {
	dir := setupTestDir(t)
	r, err := NewFileRetriever(dir, nil)
	if err != nil {
		t.Fatalf("NewFileRetriever() error = %v", err)
	}

	_, err = r.Retrieve(context.Background(), "", 5)
	if err == nil {
		t.Fatal("expected error for empty query")
	}
}

func TestFileRetriever_AddDir(t *testing.T) {
	dir1 := setupTestDir(t)
	dir2 := t.TempDir()

	// Write a different alert to dir2.
	alert := map[string]interface{}{
		"alertname":  "DiskSpaceLow",
		"severity":   "warning",
		"timestamp":  "2025-04-01T12:00:00Z",
		"root_cause": "log rotation not configured",
	}
	data, _ := json.MarshalIndent(alert, "", "  ")
	if err := os.WriteFile(filepath.Join(dir2, "disk-space.json"), data, 0644); err != nil {
		t.Fatal(err)
	}

	r, err := NewFileRetriever(dir1, nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := r.AddDir(dir2); err != nil {
		t.Fatalf("AddDir() error = %v", err)
	}

	ctx := context.Background()
	docs, err := r.Retrieve(ctx, "DiskSpaceLow disk space", 5)
	if err != nil {
		t.Fatal(err)
	}

	if len(docs) == 0 {
		t.Fatal("expected at least one result from second directory")
	}

	found := false
	for _, doc := range docs {
		if doc.Metadata["alertname"] == "DiskSpaceLow" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected to find DiskSpaceLow alert from second directory")
	}
}

func TestFileRetriever_Caching(t *testing.T) {
	dir := setupTestDir(t)
	r, err := NewFileRetriever(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// First call loads from disk.
	docs1, err := r.Retrieve(ctx, "HighCPUUsage", 5)
	if err != nil {
		t.Fatal(err)
	}

	// Second call should use cache (same results).
	docs2, err := r.Retrieve(ctx, "HighCPUUsage", 5)
	if err != nil {
		t.Fatal(err)
	}

	if len(docs1) != len(docs2) {
		t.Errorf("cache inconsistency: first=%d, second=%d", len(docs1), len(docs2))
	}
}

func TestExtractKeywords(t *testing.T) {
	tests := []struct {
		query    string
		expected []string
	}{
		{"HighCPUUsage critical", []string{"highcpuusage", "critical"}},
		{"the pod is crashing", []string{"pod", "crashing"}},
		{"  memory   leak  ", []string{"memory", "leak"}},
		{"a", nil},
	}

	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			got := extractKeywords(tt.query)
			if len(got) != len(tt.expected) {
				t.Errorf("extractKeywords(%q) = %v, want %v", tt.query, got, tt.expected)
			}
		})
	}
}

func TestExtractMarkdownMetadata(t *testing.T) {
	content := `---
title: Test Incident
alertname: HighLatency
severity: critical
---

# Body content here
`
	meta := extractMarkdownMetadata(content)

	if meta["title"] != "Test Incident" {
		t.Errorf("expected title='Test Incident', got %q", meta["title"])
	}
	if meta["alertname"] != "HighLatency" {
		t.Errorf("expected alertname='HighLatency', got %q", meta["alertname"])
	}
	if meta["severity"] != "critical" {
		t.Errorf("expected severity='critical', got %q", meta["severity"])
	}
}

func TestNewRetrieverTool(t *testing.T) {
	dir := setupTestDir(t)
	r, err := NewFileRetriever(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	tool, err := NewRetrieverTool(r)
	if err != nil {
		t.Fatalf("NewRetrieverTool() error = %v", err)
	}
	if tool == nil {
		t.Fatal("NewRetrieverTool() returned nil tool")
	}

	info, err := tool.Info(context.Background())
	if err != nil {
		t.Fatalf("tool.Info() error = %v", err)
	}
	if info.Name != "search_historical_cases" {
		t.Errorf("tool name = %q, want 'search_historical_cases'", info.Name)
	}
}

func TestNewRetrieverTool_NilRetriever(t *testing.T) {
	_, err := NewRetrieverTool(nil)
	if err == nil {
		t.Fatal("expected error for nil retriever")
	}
}

// ---------------------------------------------------------------------------
// Slice 2: Chinese retrieval, Markdown chunking, UTF-8 truncation, ctx, cache
// ---------------------------------------------------------------------------

func TestFileRetriever_ChineseQueryRecallsCase2024001(t *testing.T) {
	casesDir := filepath.Join("..", "..", "incident-cases")
	r, err := NewFileRetriever(casesDir, nil)
	if err != nil {
		t.Fatalf("NewFileRetriever(%q) error = %v", casesDir, err)
	}

	docs, err := r.Retrieve(context.Background(), "内存泄漏 频繁 GC", 5)
	if err != nil {
		t.Fatalf("Retrieve() error = %v", err)
	}
	if len(docs) == 0 {
		t.Fatal("expected Chinese query to recall CASE-2024-001, got 0 results")
	}

	if !strings.Contains(docs[0].ID, "CASE-2024-001") && docs[0].Metadata["id"] != "CASE-2024-001" {
		t.Fatalf("expected top result to be CASE-2024-001, got ID=%q meta=%v", docs[0].ID, docs[0].Metadata)
	}
}

func TestFileRetriever_MarkdownH2ChunkingRetrievesRemediationIndependently(t *testing.T) {
	casesDir := filepath.Join("..", "..", "incident-cases")
	r, err := NewFileRetriever(casesDir, nil)
	if err != nil {
		t.Fatalf("NewFileRetriever() error = %v", err)
	}

	docs, err := r.Retrieve(context.Background(), "MaxIdleConnsPerHost rollback", 3)
	if err != nil {
		t.Fatalf("Retrieve() error = %v", err)
	}
	if len(docs) == 0 {
		t.Fatal("expected remediation section match, got 0 results")
	}

	if docs[0].Metadata["section"] != "Resolution Steps" {
		t.Errorf("expected top chunk section to be 'Resolution Steps', got %q (ID=%q)", docs[0].Metadata["section"], docs[0].ID)
	}
	if !strings.Contains(docs[0].Content, "MaxIdleConnsPerHost") {
		t.Errorf("expected chunk content to contain MaxIdleConnsPerHost")
	}
}

func TestRetrieverTool_UTF8SafeTruncation(t *testing.T) {
	dir := t.TempDir()
	// Create a Chinese incident document exceeding 800 runes (each Chinese char is 3 bytes).
	longBody := strings.Repeat("内存泄漏导致GC频繁触发CPU飙升并引起服务超时。", 60) // 60 * 25 = 1500 runes
	md := "---\nid: CASE-UTF8-TEST\nalertname: HighCPU\nseverity: critical\nroot_cause: 内存泄漏\n---\n\n## 详细分析\n\n" + longBody + "\n"
	if err := os.WriteFile(filepath.Join(dir, "case-utf8.md"), []byte(md), 0644); err != nil {
		t.Fatal(err)
	}

	r, err := NewFileRetriever(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	out, err := retrieverToolHandler(context.Background(), r, &retrieverToolInput{
		Query: "内存泄漏 服务超时",
		TopK:  1,
	})
	if err != nil {
		t.Fatalf("retrieverToolHandler() error = %v", err)
	}
	if !utf8.ValidString(out) {
		t.Fatal("retrieverToolHandler() produced invalid UTF-8 string after truncation")
	}
	if !strings.Contains(out, "...(truncated)") {
		t.Error("expected truncation marker for long Chinese document")
	}
}

func TestFileRetriever_ContextCancellation(t *testing.T) {
	dir := setupTestDir(t)
	r, err := NewFileRetriever(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = r.Retrieve(ctx, "HighCPUUsage", 5)
	if err == nil {
		t.Fatal("expected error when context is cancelled")
	}
}

func TestFileRetriever_FailedRefreshPreservesPriorCache(t *testing.T) {
	dir := setupTestDir(t)
	r, err := NewFileRetriever(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.SetCacheTTL(10 * time.Millisecond)

	// Populate valid cache.
	docs1, err := r.Retrieve(context.Background(), "HighCPUUsage", 5)
	if err != nil {
		t.Fatalf("initial Retrieve() error = %v", err)
	}
	if len(docs1) == 0 {
		t.Fatal("expected initial results")
	}

	// Expire cache and remove directory to simulate refresh I/O failure.
	time.Sleep(25 * time.Millisecond)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}

	// Failed refresh must preserve prior non-empty cache instead of overwriting with empty list.
	docs2, err := r.Retrieve(context.Background(), "HighCPUUsage", 5)
	if err != nil {
		t.Fatalf("Retrieve() after failed refresh returned unexpected error: %v", err)
	}
	if len(docs2) != len(docs1) {
		t.Fatalf("expected preserved cache of %d docs, got %d", len(docs1), len(docs2))
	}
}
