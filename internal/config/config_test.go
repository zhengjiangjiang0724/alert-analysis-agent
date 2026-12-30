package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad_ExampleConfigValidatesCleanly(t *testing.T) {
	examplePath := filepath.Join("..", "..", "config.example.yaml")

	cfg, err := Load(examplePath)
	require.NoError(t, err, "config.example.yaml must load cleanly with UnmarshalExact and pass Validate()")
	require.NotNil(t, cfg)

	assert.Equal(t, "gpt-4", cfg.LLM.Model)
	assert.Equal(t, "https://api.openai.com/v1", cfg.LLM.BaseURL)
	assert.Equal(t, 60*time.Second, cfg.LLM.Timeout)
	assert.False(t, cfg.Kubernetes.Enabled, "kubernetes.enabled must default to false")
	assert.False(t, cfg.Kubernetes.InCluster)
	assert.Equal(t, "default", cfg.Kubernetes.Namespace)
	assert.Equal(t, 10*time.Second, cfg.Kubernetes.Timeout)
	assert.Equal(t, 20, cfg.Kubernetes.MaxItems)
	assert.False(t, cfg.Kubernetes.AllowMock, "kubernetes.allow_mock must default to false")
	assert.True(t, cfg.Server.Auth.Enabled)
	assert.NotEmpty(t, cfg.Server.Auth.APIKey)
	assert.True(t, cfg.Server.WebhookAuth.Enabled)
	assert.NotEmpty(t, cfg.Server.WebhookAuth.SharedSecret)
	assert.Equal(t, "/webhook/alertmanager", cfg.Server.WebhookPath)
	assert.NoError(t, cfg.ValidateLLM())
}

func TestLoad_RejectsUnknownYAMLKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "unknown.yaml")

	content := `
llm:
  api_key: "sk-test-placeholder"
  api_base_url: "https://legacy.example.com/v1"
server:
  auth:
    enabled: false
`
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))

	cfg, err := Load(path)
	assert.Error(t, err, "unknown key api_base_url must fail fast via UnmarshalExact")
	assert.Nil(t, cfg)
	assert.Contains(t, err.Error(), "api_base_url")
}

func TestLoad_IsolatedViperInstancesAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	path1 := filepath.Join(dir, "c1.yaml")
	path2 := filepath.Join(dir, "c2.yaml")

	require.NoError(t, os.WriteFile(path1, []byte(`
llm:
  model: "model-one"
server:
  auth:
    enabled: false
`), 0600))

	require.NoError(t, os.WriteFile(path2, []byte(`
server:
  auth:
    enabled: false
`), 0600))

	cfg1, err := Load(path1)
	require.NoError(t, err)
	assert.Equal(t, "model-one", cfg1.LLM.Model)

	// Second load must NOT inherit "model-one" from global viper state.
	cfg2, err := Load(path2)
	require.NoError(t, err)
	assert.Equal(t, "gpt-4", cfg2.LLM.Model)

	// Verify ALERT_AGENT_ environment variable override.
	t.Setenv("ALERT_AGENT_LLM_MODEL", "env-override-model")
	t.Setenv("ALERT_AGENT_SERVER_AUTH_ENABLED", "true")
	t.Setenv("ALERT_AGENT_SERVER_AUTH_API_KEY", "test-placeholder-key")

	cfg3, err := Load(path2)
	require.NoError(t, err)
	assert.Equal(t, "env-override-model", cfg3.LLM.Model)
	assert.True(t, cfg3.Server.Auth.Enabled)
	assert.Equal(t, "test-placeholder-key", cfg3.Server.Auth.APIKey)
}

func TestValidate_AuthAndWebhookFailClosed(t *testing.T) {
	dir := t.TempDir()

	t.Run("auth enabled with empty api_key fails", func(t *testing.T) {
		path := filepath.Join(dir, "empty-auth.yaml")
		require.NoError(t, os.WriteFile(path, []byte(`
server:
  auth:
    enabled: true
    api_key: ""
`), 0600))

		_, err := Load(path)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "server.auth.api_key")
	})

	t.Run("webhook_auth enabled with empty shared_secret fails", func(t *testing.T) {
		path := filepath.Join(dir, "empty-webhook-auth.yaml")
		require.NoError(t, os.WriteFile(path, []byte(`
server:
  auth:
    enabled: false
  webhook_auth:
    enabled: true
    shared_secret: ""
`), 0600))

		_, err := Load(path)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "server.webhook_auth.shared_secret")
	})

	t.Run("auth explicitly disabled succeeds", func(t *testing.T) {
		path := filepath.Join(dir, "auth-disabled.yaml")
		require.NoError(t, os.WriteFile(path, []byte(`
server:
  auth:
    enabled: false
`), 0600))

		cfg, err := Load(path)
		require.NoError(t, err)
		assert.False(t, cfg.Server.Auth.Enabled)
	})
}

func TestValidate_InvalidTimeoutsAndEnums(t *testing.T) {
	baseValid := func() *Config {
		return &Config{
			LLM: LLMConfig{
				APIKey:      "sk-test-placeholder",
				BaseURL:     "https://api.openai.com/v1",
				Model:       "gpt-4",
				Temperature: 0.3,
				Timeout:     30 * time.Second,
			},
			Prometheus: PrometheusConfig{
				Address: "http://localhost:9090",
				Timeout: 10 * time.Second,
			},
			Kubernetes: KubernetesConfig{
				Namespace: "default",
				Timeout:   10 * time.Second,
				MaxItems:  20,
			},
			Server: ServerConfig{
				Addr:        ":8080",
				WebhookPath: "/webhook/alertmanager",
				Timeout:     60 * time.Second,
				Auth:        AuthConfig{Enabled: false},
			},
			Analysis: AnalysisConfig{
				MaxTokens: 2048,
			},
			RAG: RAGConfig{
				CacheTTL: 5 * time.Minute,
			},
			Session: SessionConfig{
				Store:       "memory",
				TTL:         30 * time.Minute,
				MaxSessions: 100,
			},
			Aggregator: AggregatorConfig{
				WindowDuration:         5 * time.Minute,
				MinAlertsForEscalation: 3,
			},
		}
	}

	require.NoError(t, baseValid().Validate())

	cases := []struct {
		name   string
		mutate func(*Config)
		substr string
	}{
		{
			name:   "non-positive llm timeout",
			mutate: func(c *Config) { c.LLM.Timeout = 0 },
			substr: "llm.timeout",
		},
		{
			name:   "negative server timeout",
			mutate: func(c *Config) { c.Server.Timeout = -time.Second },
			substr: "server.timeout",
		},
		{
			name:   "non-positive prometheus timeout",
			mutate: func(c *Config) { c.Prometheus.Timeout = 0 },
			substr: "prometheus.timeout",
		},
		{
			name:   "temperature out of range",
			mutate: func(c *Config) { c.LLM.Temperature = 2.5 },
			substr: "llm.temperature",
		},
		{
			name:   "invalid session store enum",
			mutate: func(c *Config) { c.Session.Store = "redis" },
			substr: "session.store",
		},
		{
			name: "invalid notification platform enum",
			mutate: func(c *Config) {
				c.Notification.Platforms = []PlatformConfig{{Type: "pagerduty", Enabled: true, WebhookURL: "https://example.com"}}
			},
			substr: "notification.platforms[0].type",
		},
		{
			name:   "max_tokens non-positive",
			mutate: func(c *Config) { c.Analysis.MaxTokens = 0 },
			substr: "analysis.max_tokens",
		},
		{
			name:   "invalid webhook path",
			mutate: func(c *Config) { c.Server.WebhookPath = "webhook/alertmanager" },
			substr: "server.webhook_path",
		},
		{
			name:   "min alerts less than 1",
			mutate: func(c *Config) { c.Aggregator.MinAlertsForEscalation = 0 },
			substr: "aggregator.min_alerts_for_escalation",
		},
		{
			name:   "negative max concurrency",
			mutate: func(c *Config) { c.Analysis.MaxConcurrency = -1 },
			substr: "analysis.max_concurrency",
		},
		{
			name:   "invalid notification min_severity",
			mutate: func(c *Config) { c.Notification.MinSeverity = "urgent" },
			substr: "notification.min_severity",
		},
		{
			name:   "negative notification dedup_cooldown",
			mutate: func(c *Config) { c.Notification.DedupCooldown = -time.Second },
			substr: "notification.dedup_cooldown",
		},
		{
			name:   "non-positive kubernetes timeout",
			mutate: func(c *Config) { c.Kubernetes.Timeout = 0 },
			substr: "kubernetes.timeout",
		},
		{
			name:   "non-positive kubernetes max_items",
			mutate: func(c *Config) { c.Kubernetes.MaxItems = 0 },
			substr: "kubernetes.max_items",
		},
		{
			name: "kubernetes in_cluster and kubeconfig both set",
			mutate: func(c *Config) {
				c.Kubernetes.InCluster = true
				c.Kubernetes.Kubeconfig = "/path/to/kubeconfig"
			},
			substr: "kubernetes.in_cluster",
		},
		{
			name: "kubernetes enabled and allow_mock both true",
			mutate: func(c *Config) {
				c.Kubernetes.Enabled = true
				c.Kubernetes.AllowMock = true
			},
			substr: "kubernetes.enabled",
		},
		{
			name:   "invalid kubernetes namespace",
			mutate: func(c *Config) { c.Kubernetes.Namespace = "Invalid_Namespace" },
			substr: "kubernetes.namespace",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseValid()
			tc.mutate(cfg)
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.substr)
		})
	}
}

func TestValidateLLM(t *testing.T) {
	cfg := &Config{LLM: LLMConfig{APIKey: ""}}
	assert.Error(t, cfg.ValidateLLM())

	cfg.LLM.APIKey = "sk-test-placeholder"
	assert.NoError(t, cfg.ValidateLLM())
}
