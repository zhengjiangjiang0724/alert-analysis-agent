package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/config"
)

func TestBuildV2Config_UsesYAMLBaselineAndOnlyOverridesChangedFlags(t *testing.T) {
	cfg := &config.Config{
		RAG: config.RAGConfig{
			Enabled:     true,
			Directories: []string{"./historical-alerts", "./incident-cases"},
			CacheTTL:    10 * time.Minute,
		},
		Session: config.SessionConfig{
			Enabled:     true,
			Store:       "file",
			Directory:   "./custom-sessions",
			TTL:         45 * time.Minute,
			MaxSessions: 250,
		},
		Aggregator: config.AggregatorConfig{
			Enabled:                true,
			WindowDuration:         7 * time.Minute,
			MinAlertsForEscalation: 4,
		},
		Notification: config.NotificationConfig{
			Enabled: true,
			Platforms: []config.PlatformConfig{
				{Type: "slack", WebhookURL: "https://hooks.slack.com/services/TEST", Enabled: true, Timeout: 5 * time.Second},
			},
		},
	}

	cmd := serveCmd()
	// Parse NO flags: YAML baseline must remain completely intact.
	require.NoError(t, cmd.ParseFlags([]string{}))
	assert.True(t, isV2Enabled(cmd, cfg))

	v2cfg, err := buildV2Config(cmd, cfg, zap.NewNop())
	require.NoError(t, err)
	assert.True(t, v2cfg.EnableRAG)
	assert.Equal(t, []string{"./historical-alerts", "./incident-cases"}, v2cfg.RAGDirs)
	assert.True(t, v2cfg.EnableSession)
	assert.Equal(t, "file", v2cfg.SessionStoreType)
	assert.Equal(t, "./custom-sessions", v2cfg.SessionDir)
	assert.Equal(t, 7*time.Minute, v2cfg.AggregatorWindow)
	assert.True(t, v2cfg.EnableNotifier)
	assert.Len(t, v2cfg.NotifierConfigs, 1)

	// Explicitly change ONLY --aggregator-window: other YAML settings must remain intact.
	cmd2 := serveCmd()
	require.NoError(t, cmd2.ParseFlags([]string{"--aggregator-window", "12m"}))
	v2cfg2, err := buildV2Config(cmd2, cfg, zap.NewNop())
	require.NoError(t, err)
	assert.Equal(t, 12*time.Minute, v2cfg2.AggregatorWindow)
	assert.Equal(t, []string{"./historical-alerts", "./incident-cases"}, v2cfg2.RAGDirs)
	assert.Equal(t, "file", v2cfg2.SessionStoreType)
}

func TestVersionCommand_DoesNotRequireConfig(t *testing.T) {
	cmd := rootCmd()
	cmd.SetArgs([]string{"version"})
	assert.NoError(t, cmd.Execute())
}
