package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cloudwego/eino/components/tool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKubernetesTool_DisabledByDefault(t *testing.T) {
	k8sTool, err := NewKubernetesQueryTool()
	require.NoError(t, err)

	invokable, ok := k8sTool.(tool.InvokableTool)
	require.True(t, ok)

	out, err := invokable.InvokableRun(context.Background(), `{"namespace":"prod","pod_name":"api-0","resource_type":"pod"}`)
	assert.ErrorIs(t, err, ErrKubernetesNotConfigured)
	assert.Empty(t, out)
}

func TestKubernetesTool_ExplicitAllowMock(t *testing.T) {
	k8sTool, err := NewKubernetesQueryToolWithConfig(KubernetesConfig{AllowMock: true})
	require.NoError(t, err)

	invokable, ok := k8sTool.(tool.InvokableTool)
	require.True(t, ok)

	out, err := invokable.InvokableRun(context.Background(), `{"namespace":"prod","pod_name":"api-0","resource_type":"pod"}`)
	require.NoError(t, err)
	assert.Contains(t, out, "api-0")
	assert.Contains(t, out, "Mock data")
}

func TestPrometheusTool_RespectsInjectedConfig(t *testing.T) {
	// Point env var to an unreachable URL to prove injected config takes precedence.
	t.Setenv("PROMETHEUS_URL", "http://127.0.0.1:1")

	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/query", r.URL.Path)
		gotQuery = r.URL.Query().Get("query")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pod":"web-1"},"value":[1700000000,"0.95"]}]}}`))
	}))
	defer srv.Close()

	promTool, err := NewPrometheusQueryToolWithConfig(PrometheusConfig{
		Address: srv.URL,
		Timeout: 5 * time.Second,
	})
	require.NoError(t, err)

	invokable, ok := promTool.(tool.InvokableTool)
	require.True(t, ok)

	args, _ := json.Marshal(map[string]string{"query": "up"})
	out, err := invokable.InvokableRun(context.Background(), string(args))
	require.NoError(t, err)
	assert.Equal(t, "up", gotQuery)
	assert.Contains(t, out, "web-1")
}

func TestRunbookTool_RespectsInjectedConfig(t *testing.T) {
	// Point env var to a nonexistent directory to prove injected config takes precedence.
	t.Setenv("RUNBOOK_DIR", filepath.Join(t.TempDir(), "does-not-exist"))

	runbookDir := t.TempDir()
	require.NoError(t, os.WriteFile(
		filepath.Join(runbookDir, "HighMemoryUsage.md"),
		[]byte("# High Memory Usage\n\nCheck heap profile and restart leaking worker."),
		0600,
	))

	rbTool, err := NewRunbookLookupToolWithConfig(RunbookConfig{Dir: runbookDir})
	require.NoError(t, err)

	invokable, ok := rbTool.(tool.InvokableTool)
	require.True(t, ok)

	out, err := invokable.InvokableRun(context.Background(), `{"alert_name":"HighMemoryUsage"}`)
	require.NoError(t, err)
	assert.Contains(t, out, "HighMemoryUsage.md")
	assert.Contains(t, out, "Check heap profile")
}

// ---------------------------------------------------------------------------
// Slice 2: Prometheus response cap & auth headers, Runbook file size cap
// ---------------------------------------------------------------------------

func TestPrometheusTool_ResponseSizeCapAndAuthHeaders(t *testing.T) {
	var gotAuth, gotCustom string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCustom = r.Header.Get("X-Scope-OrgID")
		w.Header().Set("Content-Type", "application/json")
		// Emit oversized payload containing multi-byte UTF-8 characters.
		payload := `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"desc":"` + strings.Repeat("高负载告警", 200) + `"}}]}}`
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	promTool, err := NewPrometheusQueryToolWithConfig(PrometheusConfig{
		Address:          srv.URL,
		Timeout:          5 * time.Second,
		BearerToken:      "prom-secret-token",
		Headers:          map[string]string{"X-Scope-OrgID": "tenant-prod"},
		MaxResponseBytes: 256,
	})
	require.NoError(t, err)

	invokable, ok := promTool.(tool.InvokableTool)
	require.True(t, ok)

	out, err := invokable.InvokableRun(context.Background(), `{"query":"up"}`)
	require.NoError(t, err)
	assert.Equal(t, "Bearer prom-secret-token", gotAuth)
	assert.Equal(t, "tenant-prod", gotCustom)
	assert.Contains(t, out, "truncated")
	assert.True(t, utf8.ValidString(out), "truncated prometheus output must remain valid UTF-8")
}

func TestRunbookTool_FileSizeCapUTF8Safe(t *testing.T) {
	runbookDir := t.TempDir()
	// Write a runbook exceeding the configured byte cap with Chinese multi-byte UTF-8 characters.
	bigContent := "# HighCPUUsage\n\n" + strings.Repeat("排查步骤：检查容器 CPU 限流与 GC 停顿时间。\n", 50)
	require.NoError(t, os.WriteFile(filepath.Join(runbookDir, "HighCPUUsage.md"), []byte(bigContent), 0600))

	rbTool, err := NewRunbookLookupToolWithConfig(RunbookConfig{
		Dir:          runbookDir,
		MaxFileBytes: 200,
	})
	require.NoError(t, err)

	invokable, ok := rbTool.(tool.InvokableTool)
	require.True(t, ok)

	out, err := invokable.InvokableRun(context.Background(), `{"alert_name":"HighCPUUsage"}`)
	require.NoError(t, err)
	assert.Contains(t, out, "truncated")
	assert.True(t, utf8.ValidString(out), "truncated runbook content must remain valid UTF-8")
	assert.Less(t, len(out), 400)
}
