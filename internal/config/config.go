package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/viper"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/notifier"
)

// Config holds all configuration for the alert analysis agent.
type Config struct {
	LLM          LLMConfig          `mapstructure:"llm"`
	Prometheus   PrometheusConfig   `mapstructure:"prometheus"`
	Kubernetes   KubernetesConfig   `mapstructure:"kubernetes"`
	Server       ServerConfig       `mapstructure:"server"`
	Analysis     AnalysisConfig     `mapstructure:"analysis"`
	Runbook      RunbookConfig      `mapstructure:"runbook"`
	RAG          RAGConfig          `mapstructure:"rag"`
	Session      SessionConfig      `mapstructure:"session"`
	Aggregator   AggregatorConfig   `mapstructure:"aggregator"`
	Notification NotificationConfig `mapstructure:"notification"`
}

// LLMConfig holds settings for the language model backend.
type LLMConfig struct {
	APIKey      string        `mapstructure:"api_key"`
	BaseURL     string        `mapstructure:"base_url"`
	Model       string        `mapstructure:"model"`
	Temperature float64       `mapstructure:"temperature"`
	Timeout     time.Duration `mapstructure:"timeout"`
}

// PrometheusConfig holds Prometheus connection and optional auth settings.
type PrometheusConfig struct {
	Address           string            `mapstructure:"address"`
	Timeout           time.Duration     `mapstructure:"timeout"`
	BearerToken       string            `mapstructure:"bearer_token"`
	BasicAuthUser     string            `mapstructure:"basic_auth_user"`
	BasicAuthPassword string            `mapstructure:"basic_auth_password"`
	Headers           map[string]string `mapstructure:"headers"`
}

// KubernetesConfig holds read-only Kubernetes client settings.
type KubernetesConfig struct {
	Enabled    bool          `mapstructure:"enabled"`
	Kubeconfig string        `mapstructure:"kubeconfig"`
	InCluster  bool          `mapstructure:"in_cluster"`
	Namespace  string        `mapstructure:"namespace"`
	Timeout    time.Duration `mapstructure:"timeout"`
	MaxItems   int           `mapstructure:"max_items"`
	AllowMock  bool          `mapstructure:"allow_mock"`
}

// AuthConfig holds authentication settings for /api/* HTTP endpoints.
type AuthConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	APIKey  string `mapstructure:"api_key"`
}

// WebhookAuthConfig holds verification settings for Alertmanager webhooks.
type WebhookAuthConfig struct {
	Enabled      bool   `mapstructure:"enabled"`
	SharedSecret string `mapstructure:"shared_secret"`
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Addr        string            `mapstructure:"addr"`
	WebhookPath string            `mapstructure:"webhook_path"`
	Timeout     time.Duration     `mapstructure:"timeout"`
	Auth        AuthConfig        `mapstructure:"auth"`
	WebhookAuth WebhookAuthConfig `mapstructure:"webhook_auth"`
}

// AnalysisConfig holds analysis-related settings.
type AnalysisConfig struct {
	MaxTokens      int    `mapstructure:"max_tokens"`
	MaxConcurrency int    `mapstructure:"max_concurrency"`
	SystemPrompt   string `mapstructure:"system_prompt"`
}

// RunbookConfig holds runbook directory settings.
type RunbookConfig struct {
	Dir string `mapstructure:"dir"`
}

// RAGConfig holds settings for Retrieval-Augmented Generation.
type RAGConfig struct {
	Enabled     bool          `mapstructure:"enabled"`
	Directories []string      `mapstructure:"directories"`
	CacheTTL    time.Duration `mapstructure:"cache_ttl"`
}

// SessionConfig holds settings for multi-turn conversation sessions.
type SessionConfig struct {
	Enabled     bool          `mapstructure:"enabled"`
	Store       string        `mapstructure:"store"` // "memory" or "file"
	Directory   string        `mapstructure:"directory"`
	TTL         time.Duration `mapstructure:"ttl"`
	MaxSessions int           `mapstructure:"max_sessions"`
}

// AggregatorConfig holds settings for alert aggregation and escalation.
type AggregatorConfig struct {
	Enabled                bool          `mapstructure:"enabled"`
	WindowDuration         time.Duration `mapstructure:"window_duration"`
	MinAlertsForEscalation int           `mapstructure:"min_alerts_for_escalation"`
}

// NotificationConfig holds settings for external notification platforms.
type NotificationConfig struct {
	Enabled       bool             `mapstructure:"enabled"`
	MinSeverity   string           `mapstructure:"min_severity"`
	DedupCooldown time.Duration    `mapstructure:"dedup_cooldown"`
	Platforms     []PlatformConfig `mapstructure:"platforms"`
}

// PlatformConfig holds settings for a single notification platform.
type PlatformConfig struct {
	Type       string        `mapstructure:"type"` // "feishu", "slack", or "dingtalk"
	WebhookURL string        `mapstructure:"webhook_url"`
	Secret     string        `mapstructure:"secret"`
	Enabled    bool          `mapstructure:"enabled"`
	Timeout    time.Duration `mapstructure:"timeout"`
}

// setDefaults configures default values on an isolated viper instance.
func setDefaults(v *viper.Viper) {
	// LLM defaults
	v.SetDefault("llm.api_key", "")
	v.SetDefault("llm.base_url", "https://api.openai.com/v1")
	v.SetDefault("llm.model", "gpt-4")
	v.SetDefault("llm.temperature", 0.3)
	v.SetDefault("llm.timeout", 60*time.Second)

	// Prometheus defaults
	v.SetDefault("prometheus.address", "http://localhost:9090")
	v.SetDefault("prometheus.timeout", 30*time.Second)
	v.SetDefault("prometheus.bearer_token", "")
	v.SetDefault("prometheus.basic_auth_user", "")
	v.SetDefault("prometheus.basic_auth_password", "")
	v.SetDefault("prometheus.headers", map[string]string{})

	// Kubernetes defaults (disabled by default; allow_mock strictly opt-in)
	v.SetDefault("kubernetes.enabled", false)
	v.SetDefault("kubernetes.kubeconfig", "")
	v.SetDefault("kubernetes.in_cluster", false)
	v.SetDefault("kubernetes.namespace", "default")
	v.SetDefault("kubernetes.timeout", 10*time.Second)
	v.SetDefault("kubernetes.max_items", 20)
	v.SetDefault("kubernetes.allow_mock", false)

	// Server defaults (API auth enabled by default — fail closed unless explicitly disabled)
	v.SetDefault("server.addr", ":8080")
	v.SetDefault("server.webhook_path", "/webhook/alertmanager")
	v.SetDefault("server.timeout", 60*time.Second)
	v.SetDefault("server.auth.enabled", true)
	v.SetDefault("server.auth.api_key", "")
	v.SetDefault("server.webhook_auth.enabled", false)
	v.SetDefault("server.webhook_auth.shared_secret", "")

	// Analysis defaults
	v.SetDefault("analysis.max_tokens", 4096)
	v.SetDefault("analysis.max_concurrency", 5)
	v.SetDefault("analysis.system_prompt", "")

	// Runbook defaults
	v.SetDefault("runbook.dir", "./runbooks")

	// RAG defaults (disabled by default)
	v.SetDefault("rag.enabled", false)
	v.SetDefault("rag.directories", []string{"./historical-alerts", "./incident-cases", "./runbooks"})
	v.SetDefault("rag.cache_ttl", 5*time.Minute)

	// Session defaults (disabled by default)
	v.SetDefault("session.enabled", false)
	v.SetDefault("session.store", "memory")
	v.SetDefault("session.directory", "./sessions")
	v.SetDefault("session.ttl", 30*time.Minute)
	v.SetDefault("session.max_sessions", 100)

	// Aggregator defaults (disabled by default)
	v.SetDefault("aggregator.enabled", false)
	v.SetDefault("aggregator.window_duration", 5*time.Minute)
	v.SetDefault("aggregator.min_alerts_for_escalation", 3)

	// Notification defaults (disabled by default)
	v.SetDefault("notification.enabled", false)
	v.SetDefault("notification.min_severity", "")
	v.SetDefault("notification.dedup_cooldown", 0)
	v.SetDefault("notification.platforms", []PlatformConfig{})
}

// setupEnvOverride enables environment variable overrides with the ALERT_AGENT_ prefix.
// Nested keys are separated by underscores (e.g., ALERT_AGENT_LLM_API_KEY).
func setupEnvOverride(v *viper.Viper) {
	v.SetEnvPrefix("ALERT_AGENT")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
}

// Load reads configuration from the YAML file at the given path using an isolated
// Viper instance, applies defaults and environment variable overrides, rejects
// unknown keys via UnmarshalExact, and validates the resulting configuration.
func Load(path string) (*Config, error) {
	v := viper.New()
	setDefaults(v)
	setupEnvOverride(v)

	if path != "" {
		v.SetConfigFile(path)
		v.SetConfigType("yaml")

		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("reading config file %s: %w", path, err)
		}
	}

	var cfg Config
	if err := v.UnmarshalExact(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshalling config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating config: %w", err)
	}

	return &cfg, nil
}

// Validate checks structural invariants, positive timeouts, valid enum values,
// and authentication/webhook configuration consistency.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config must not be nil")
	}

	// LLM validation
	if strings.TrimSpace(c.LLM.Model) == "" {
		return fmt.Errorf("llm.model is required")
	}
	if err := validateHTTPURL("llm.base_url", c.LLM.BaseURL); err != nil {
		return err
	}
	if c.LLM.Temperature < 0 || c.LLM.Temperature > 2 {
		return fmt.Errorf("llm.temperature must be between 0 and 2, got %v", c.LLM.Temperature)
	}
	if c.LLM.Timeout <= 0 {
		return fmt.Errorf("llm.timeout must be positive, got %s", c.LLM.Timeout)
	}

	// Prometheus validation
	if err := validateHTTPURL("prometheus.address", c.Prometheus.Address); err != nil {
		return err
	}
	if c.Prometheus.Timeout <= 0 {
		return fmt.Errorf("prometheus.timeout must be positive, got %s", c.Prometheus.Timeout)
	}

	// Kubernetes validation
	if c.Kubernetes.Timeout <= 0 {
		return fmt.Errorf("kubernetes.timeout must be positive, got %s", c.Kubernetes.Timeout)
	}
	if c.Kubernetes.MaxItems <= 0 {
		return fmt.Errorf("kubernetes.max_items must be positive, got %d", c.Kubernetes.MaxItems)
	}
	if c.Kubernetes.InCluster && strings.TrimSpace(c.Kubernetes.Kubeconfig) != "" {
		return fmt.Errorf("kubernetes.in_cluster and kubernetes.kubeconfig cannot both be set")
	}
	if c.Kubernetes.Enabled && c.Kubernetes.AllowMock {
		return fmt.Errorf("kubernetes.enabled and kubernetes.allow_mock cannot both be true")
	}
	if ns := strings.TrimSpace(c.Kubernetes.Namespace); ns != "" {
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			return fmt.Errorf("kubernetes.namespace %q is invalid: %s", ns, strings.Join(errs, "; "))
		}
	}

	// Server validation
	if strings.TrimSpace(c.Server.Addr) == "" {
		return fmt.Errorf("server.addr is required")
	}
	if strings.TrimSpace(c.Server.WebhookPath) == "" || !strings.HasPrefix(c.Server.WebhookPath, "/") {
		return fmt.Errorf("server.webhook_path must start with '/', got %q", c.Server.WebhookPath)
	}
	if c.Server.Timeout <= 0 {
		return fmt.Errorf("server.timeout must be positive, got %s", c.Server.Timeout)
	}
	if c.Server.Auth.Enabled && strings.TrimSpace(c.Server.Auth.APIKey) == "" {
		return fmt.Errorf("server.auth.api_key is required when server.auth.enabled is true")
	}
	if c.Server.WebhookAuth.Enabled && strings.TrimSpace(c.Server.WebhookAuth.SharedSecret) == "" {
		return fmt.Errorf("server.webhook_auth.shared_secret is required when server.webhook_auth.enabled is true")
	}

	// Analysis validation
	if c.Analysis.MaxTokens <= 0 {
		return fmt.Errorf("analysis.max_tokens must be positive, got %d", c.Analysis.MaxTokens)
	}
	if c.Analysis.MaxConcurrency < 0 {
		return fmt.Errorf("analysis.max_concurrency must be non-negative, got %d", c.Analysis.MaxConcurrency)
	}

	// RAG validation
	if c.RAG.CacheTTL <= 0 {
		return fmt.Errorf("rag.cache_ttl must be positive, got %s", c.RAG.CacheTTL)
	}
	if c.RAG.Enabled && len(c.RAG.Directories) == 0 {
		return fmt.Errorf("rag.directories must not be empty when rag.enabled is true")
	}

	// Session validation
	switch c.Session.Store {
	case "memory", "file":
	default:
		return fmt.Errorf("session.store must be 'memory' or 'file', got %q", c.Session.Store)
	}
	if c.Session.TTL <= 0 {
		return fmt.Errorf("session.ttl must be positive, got %s", c.Session.TTL)
	}
	if c.Session.MaxSessions <= 0 {
		return fmt.Errorf("session.max_sessions must be positive, got %d", c.Session.MaxSessions)
	}
	if c.Session.Enabled && c.Session.Store == "file" && strings.TrimSpace(c.Session.Directory) == "" {
		return fmt.Errorf("session.directory is required when session.store is 'file'")
	}

	// Aggregator validation
	if c.Aggregator.WindowDuration <= 0 {
		return fmt.Errorf("aggregator.window_duration must be positive, got %s", c.Aggregator.WindowDuration)
	}
	if c.Aggregator.MinAlertsForEscalation < 1 {
		return fmt.Errorf("aggregator.min_alerts_for_escalation must be at least 1, got %d", c.Aggregator.MinAlertsForEscalation)
	}

	// Notification validation
	switch strings.ToLower(strings.TrimSpace(c.Notification.MinSeverity)) {
	case "", "info", "warning", "critical":
	default:
		return fmt.Errorf("notification.min_severity must be '', 'info', 'warning', or 'critical', got %q", c.Notification.MinSeverity)
	}
	if c.Notification.DedupCooldown < 0 {
		return fmt.Errorf("notification.dedup_cooldown must be non-negative, got %s", c.Notification.DedupCooldown)
	}
	for i, p := range c.Notification.Platforms {
		switch p.Type {
		case "feishu", "slack", "dingtalk":
		default:
			return fmt.Errorf("notification.platforms[%d].type must be 'feishu', 'slack', or 'dingtalk', got %q", i, p.Type)
		}
		if p.Timeout < 0 {
			return fmt.Errorf("notification.platforms[%d].timeout must be non-negative, got %s", i, p.Timeout)
		}
		if c.Notification.Enabled && p.Enabled && strings.TrimSpace(p.WebhookURL) == "" {
			return fmt.Errorf("notification.platforms[%d].webhook_url is required when enabled", i)
		}
	}

	return nil
}

// ValidateLLM validates that required LLM credentials are present before
// instantiating a live LLM client.
func (c *Config) ValidateLLM() error {
	if c == nil {
		return fmt.Errorf("config must not be nil")
	}
	if strings.TrimSpace(c.LLM.APIKey) == "" {
		return fmt.Errorf("llm.api_key is required (set in config or ALERT_AGENT_LLM_API_KEY)")
	}
	return nil
}

func validateHTTPURL(field, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%s is required", field)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be a valid http/https URL, got %q", field, raw)
	}
	return nil
}

// ToNotifierConfigs converts the notification platform configs to notifier.Config slices.
// This is used by the agent package to build the full V2Config without circular imports.
func (c *Config) ToNotifierConfigs() []notifier.Config {
	var configs []notifier.Config
	for _, p := range c.Notification.Platforms {
		configs = append(configs, notifier.Config{
			WebhookURL: p.WebhookURL,
			Platform:   p.Type,
			Secret:     p.Secret,
			Enabled:    p.Enabled,
			Timeout:    p.Timeout,
		})
	}
	return configs
}
