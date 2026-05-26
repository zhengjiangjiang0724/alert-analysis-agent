package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/viper"

	"github.com/sre/alert-analysis-agent/internal/notifier"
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
	APIKey      string  `mapstructure:"api_key"`
	BaseURL     string  `mapstructure:"base_url"`
	Model       string  `mapstructure:"model"`
	Temperature float64 `mapstructure:"temperature"`
}

// PrometheusConfig holds Prometheus connection settings.
type PrometheusConfig struct {
	Address string        `mapstructure:"address"`
	Timeout time.Duration `mapstructure:"timeout"`
}

// KubernetesConfig holds Kubernetes client settings.
type KubernetesConfig struct {
	Kubeconfig string `mapstructure:"kubeconfig"`
	InCluster  bool   `mapstructure:"in_cluster"`
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Addr        string        `mapstructure:"addr"`
	WebhookPath string        `mapstructure:"webhook_path"`
	Timeout     time.Duration `mapstructure:"timeout"`
}

// AnalysisConfig holds analysis-related settings.
type AnalysisConfig struct {
	MaxTokens      int    `mapstructure:"max_tokens"`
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
	Enabled               bool          `mapstructure:"enabled"`
	WindowDuration        time.Duration `mapstructure:"window_duration"`
	MinAlertsForEscalation int          `mapstructure:"min_alerts_for_escalation"`
}

// NotificationConfig holds settings for external notification platforms.
type NotificationConfig struct {
	Enabled   bool             `mapstructure:"enabled"`
	Platforms []PlatformConfig `mapstructure:"platforms"`
}

// PlatformConfig holds settings for a single notification platform.
type PlatformConfig struct {
	Type       string        `mapstructure:"type"` // "feishu", "slack", or "dingtalk"
	WebhookURL string        `mapstructure:"webhook_url"`
	Enabled    bool          `mapstructure:"enabled"`
	Timeout    time.Duration `mapstructure:"timeout"`
}

// setDefaults configures default values for all config keys.
func setDefaults() {
	// LLM defaults
	viper.SetDefault("llm.api_key", "")
	viper.SetDefault("llm.base_url", "https://api.openai.com/v1")
	viper.SetDefault("llm.model", "gpt-4")
	viper.SetDefault("llm.temperature", 0.3)

	// Prometheus defaults
	viper.SetDefault("prometheus.address", "http://localhost:9090")
	viper.SetDefault("prometheus.timeout", 30*time.Second)

	// Kubernetes defaults
	viper.SetDefault("kubernetes.kubeconfig", "")
	viper.SetDefault("kubernetes.in_cluster", false)

	// Server defaults
	viper.SetDefault("server.addr", ":8080")
	viper.SetDefault("server.webhook_path", "/webhook")
	viper.SetDefault("server.timeout", 60*time.Second)

	// Analysis defaults
	viper.SetDefault("analysis.max_tokens", 4096)
	viper.SetDefault("analysis.system_prompt", "You are an SRE alert analysis agent. Analyze the alert, correlate with runbooks, and provide actionable remediation steps.")

	// Runbook defaults
	viper.SetDefault("runbook.dir", "./runbooks")

	// RAG defaults (disabled by default)
	viper.SetDefault("rag.enabled", false)
	viper.SetDefault("rag.directories", []string{"./docs", "./runbooks"})
	viper.SetDefault("rag.cache_ttl", 5*time.Minute)

	// Session defaults (disabled by default)
	viper.SetDefault("session.enabled", false)
	viper.SetDefault("session.store", "memory")
	viper.SetDefault("session.directory", "./sessions")
	viper.SetDefault("session.ttl", 30*time.Minute)
	viper.SetDefault("session.max_sessions", 100)

	// Aggregator defaults (disabled by default)
	viper.SetDefault("aggregator.enabled", false)
	viper.SetDefault("aggregator.window_duration", 5*time.Minute)
	viper.SetDefault("aggregator.min_alerts_for_escalation", 3)

	// Notification defaults (disabled by default)
	viper.SetDefault("notification.enabled", false)
}

// setupEnvOverride enables environment variable overrides with the ALERT_AGENT_ prefix.
// Nested keys are separated by underscores (e.g., ALERT_AGENT_LLM_API_KEY).
func setupEnvOverride() {
	viper.SetEnvPrefix("ALERT_AGENT")
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	viper.AutomaticEnv()
}

// Load reads configuration from the YAML file at the given path,
// applies defaults, and merges environment variable overrides.
func Load(path string) (*Config, error) {
	setDefaults()
	setupEnvOverride()

	if path != "" {
		viper.SetConfigFile(path)
		viper.SetConfigType("yaml")

		if err := viper.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("reading config file %s: %w", path, err)
		}
	}

	var cfg Config
	if err := viper.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshalling config: %w", err)
	}

	return &cfg, nil
}

// ToNotifierConfigs converts the notification platform configs to notifier.Config slices.
// This is used by the agent package to build the full V2Config without circular imports.
func (c *Config) ToNotifierConfigs() []notifier.Config {
	var configs []notifier.Config
	for _, p := range c.Notification.Platforms {
		configs = append(configs, notifier.Config{
			WebhookURL: p.WebhookURL,
			Platform:   p.Type,
			Enabled:    p.Enabled,
			Timeout:    p.Timeout,
		})
	}
	return configs
}
