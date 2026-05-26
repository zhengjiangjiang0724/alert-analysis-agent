// Package main is the CLI entry point for the alert analysis agent.
// It uses cobra for command structure and viper for configuration management.
//
// V2 features (enabled with --v2 or any V2-specific flag):
//   - RAG-enhanced analysis with historical case retrieval (--rag-dirs)
//   - Multi-turn conversational analysis (--enable-session)
//   - Alert aggregation and storm detection (--enable-aggregator, --aggregator-window)
//   - Multi-platform notifications (--notifier)
//   - Interactive chat subcommand for conversational analysis
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/sre/alert-analysis-agent/internal/agent"
	"github.com/sre/alert-analysis-agent/internal/config"
	"github.com/sre/alert-analysis-agent/internal/model"
	"github.com/sre/alert-analysis-agent/internal/notifier"
	"github.com/sre/alert-analysis-agent/internal/server"
)

// Build-time variables set via ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// Global flags.
var (
	configPath string
	logLevel   string
)

// V2 flags (serve command).
var (
	flagV2               bool
	flagRAGDirs          string
	flagEnableSession    bool
	flagEnableAggregator bool
	flagAggregatorWindow time.Duration
	flagNotifier         string
)

func main() {
	if err := rootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

// rootCmd builds and returns the root cobra command with all subcommands registered.
func rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "alert-agent",
		Short: "AI-powered alert analysis agent",
		Long: `An SRE alert analysis agent that correlates alerts with runbooks and metrics
to provide actionable remediation steps.

V2 features include RAG-enhanced analysis, multi-turn chat sessions, alert
aggregation/storm detection, and multi-platform notifications (Feishu, Slack,
DingTalk). Enable V2 with --v2 or any V2-specific flag on the serve command.`,
		// If no subcommand is specified, default to 'serve'.
		RunE: func(cmd *cobra.Command, args []string) error {
			return runServe(cmd, args)
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	// Global flags.
	root.PersistentFlags().StringVarP(&configPath, "config", "c", "config.yaml", "config file path")
	root.PersistentFlags().StringVar(&logLevel, "log-level", "info", "log level (debug, info, warn, error)")

	// Bind flags to viper.
	viper.BindPFlag("config", root.PersistentFlags().Lookup("config"))
	viper.BindPFlag("log_level", root.PersistentFlags().Lookup("log-level"))

	// Register subcommands.
	root.AddCommand(serveCmd())
	root.AddCommand(analyzeCmd())
	root.AddCommand(chatCmd())
	root.AddCommand(versionCmd())

	return root
}

// ---------------------------------------------------------------------------
// serve subcommand
// ---------------------------------------------------------------------------

func serveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the HTTP server",
		Long: `Start the alert analysis HTTP server with webhook ingestion and analysis API endpoints.

V2 features can be enabled with the flags below. When any V2 flag is set, the
server starts with both V1 and V2 API endpoints registered:
  POST /api/analyze/v2       – RAG-enhanced single alert analysis
  POST /api/analyze/batch    – batch analysis with aggregation
  POST /api/chat/:session_id – multi-turn conversational analysis
  GET  /api/sessions/:id     – list sessions for an alert`,
		RunE: runServe,
	}

	// V2 flags.
	cmd.Flags().BoolVar(&flagV2, "v2", false, "enable V2 analyzer with all features from config")
	cmd.Flags().StringVar(&flagRAGDirs, "rag-dirs", "", "comma-separated list of directories for RAG historical case retrieval")
	cmd.Flags().BoolVar(&flagEnableSession, "enable-session", false, "enable multi-turn chat session support")
	cmd.Flags().BoolVar(&flagEnableAggregator, "enable-aggregator", false, "enable alert aggregation and storm detection")
	cmd.Flags().DurationVar(&flagAggregatorWindow, "aggregator-window", 5*time.Minute, "sliding window duration for alert aggregation")
	cmd.Flags().StringVar(&flagNotifier, "notifier", "", "comma-separated notifier configs (format: platform:webhookURL, e.g. feishu:https://...,slack:https://...)")

	return cmd
}

// isV2Enabled returns true if any V2 flag is set.
func isV2Enabled() bool {
	return flagV2 ||
		flagRAGDirs != "" ||
		flagEnableSession ||
		flagEnableAggregator ||
		flagNotifier != ""
}

// buildV2Config constructs an agent.V2Config from CLI flags.
func buildV2Config(logger *zap.Logger) agent.V2Config {
	v2cfg := agent.V2Config{}

	// RAG configuration.
	if flagRAGDirs != "" {
		dirs := strings.Split(flagRAGDirs, ",")
		for i := range dirs {
			dirs[i] = strings.TrimSpace(dirs[i])
		}
		v2cfg.EnableRAG = true
		v2cfg.RAGDirs = dirs
		logger.Info("V2 RAG enabled", zap.Strings("dirs", dirs))
	}

	// Session configuration.
	if flagEnableSession || flagV2 {
		v2cfg.EnableSession = true
		logger.Info("V2 session support enabled")
	}

	// Aggregator configuration.
	if flagEnableAggregator || flagV2 {
		v2cfg.EnableAggregator = true
		v2cfg.AggregatorWindow = flagAggregatorWindow
		logger.Info("V2 aggregator enabled", zap.Duration("window", flagAggregatorWindow))
	}

	// Notifier configuration.
	if flagNotifier != "" {
		notifierConfigs, err := parseNotifierFlag(flagNotifier)
		if err != nil {
			logger.Warn("failed to parse --notifier flag", zap.Error(err))
		} else if len(notifierConfigs) > 0 {
			v2cfg.EnableNotifier = true
			v2cfg.NotifierConfigs = notifierConfigs
			logger.Info("V2 notifiers configured", zap.Int("count", len(notifierConfigs)))
		}
	}

	return v2cfg
}

// parseNotifierFlag parses the --notifier flag value.
// Format: "platform:webhookURL,platform:webhookURL,..."
// Example: "feishu:https://hooks.feishu.cn/xxx,slack:https://hooks.slack.com/xxx"
func parseNotifierFlag(raw string) ([]notifier.Config, error) {
	if raw == "" {
		return nil, nil
	}

	var configs []notifier.Config
	entries := strings.Split(raw, ",")

	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		// Split on first colon only (URLs contain colons).
		idx := strings.Index(entry, ":")
		if idx <= 0 {
			return nil, fmt.Errorf("invalid notifier entry %q: expected format platform:webhookURL", entry)
		}

		platform := strings.TrimSpace(entry[:idx])
		webhookURL := strings.TrimSpace(entry[idx+1:])

		if platform == "" {
			return nil, fmt.Errorf("invalid notifier entry %q: platform is empty", entry)
		}
		if webhookURL == "" {
			return nil, fmt.Errorf("invalid notifier entry %q: webhook URL is empty", entry)
		}

		configs = append(configs, notifier.Config{
			Platform:   platform,
			WebhookURL: webhookURL,
			Enabled:    true,
		})
	}

	return configs, nil
}

func runServe(cmd *cobra.Command, _ []string) error {
	printBanner()

	// Load configuration.
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	// Create structured logger.
	logger, err := buildLogger(logLevel)
	if err != nil {
		return fmt.Errorf("creating logger: %w", err)
	}
	defer logger.Sync() //nolint:errcheck

	logger.Info("configuration loaded",
		zap.String("config_file", configPath),
		zap.String("server_addr", cfg.Server.Addr),
	)

	// Map config.ServerConfig to server.Config.
	serverCfg := mapServerConfig(cfg.Server)

	// Create the base V1 alert analyzer.
	analyzer, err := agent.NewAlertAnalyzer(cfg, logger)
	if err != nil {
		return fmt.Errorf("creating analyzer: %w", err)
	}

	// Determine if V2 mode is active.
	v2Enabled := isV2Enabled()
	// Also check if the cmd has the --v2 flag (for when runServe is called as default).
	if cmd != nil && !v2Enabled {
		if v, _ := cmd.Flags().GetBool("v2"); v {
			v2Enabled = true
		}
	}

	var srv *server.Server

	if v2Enabled {
		logger.Info("V2 mode enabled, initializing V2 analyzer...")
		v2cfg := buildV2Config(logger)

		v2Analyzer, err := agent.NewV2Analyzer(cfg, logger, v2cfg)
		if err != nil {
			return fmt.Errorf("creating V2 analyzer: %w", err)
		}

		// The V2Analyzer also satisfies the server.Analyzer interface (it has Analyze method).
		// We pass both: the base analyzer for V1 routes and the V2 analyzer for V2 routes.
		srv = server.NewV2(analyzer, v2Analyzer, logger, serverCfg)
	} else {
		// V1-only mode (backward compatible).
		srv = server.New(analyzer, logger, serverCfg)
	}

	// Set up graceful shutdown on SIGTERM/SIGINT.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// Run server in a goroutine so we can listen for shutdown signals.
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run()
	}()

	// Wait for either server error or shutdown signal.
	select {
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("server error: %w", err)
		}
	case <-ctx.Done():
		logger.Info("received shutdown signal, stopping server...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), serverCfg.ShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown failed: %w", err)
		}
		logger.Info("server stopped gracefully")
	}

	return nil
}

// mapServerConfig converts a config.ServerConfig to a server.Config.
func mapServerConfig(sc config.ServerConfig) server.Config {
	cfg := server.DefaultConfig()

	// Extract port from Addr (e.g., ":8080" -> "8080").
	if sc.Addr != "" {
		cfg.Port = strings.TrimPrefix(sc.Addr, ":")
	}

	// Use Timeout for both read and write timeouts if set.
	if sc.Timeout > 0 {
		cfg.ReadTimeout = sc.Timeout
		cfg.WriteTimeout = sc.Timeout
		cfg.AnalysisTimeout = sc.Timeout
	}

	return cfg
}

// ---------------------------------------------------------------------------
// analyze subcommand
// ---------------------------------------------------------------------------

func analyzeCmd() *cobra.Command {
	var alertFile string

	cmd := &cobra.Command{
		Use:   "analyze",
		Short: "Analyze a single alert",
		Long:  "Read an alert from a JSON file or stdin and perform AI-driven analysis.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAnalyze(alertFile)
		},
	}

	cmd.Flags().StringVarP(&alertFile, "file", "f", "", "JSON file containing alert data (reads from stdin if not specified)")

	return cmd
}

func runAnalyze(alertFile string) error {
	// Load configuration.
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	// Create logger (less verbose for CLI mode).
	logger, err := buildLogger(logLevel)
	if err != nil {
		return fmt.Errorf("creating logger: %w", err)
	}
	defer logger.Sync() //nolint:errcheck

	// Read alert JSON.
	var alertData []byte
	if alertFile != "" {
		alertData, err = os.ReadFile(alertFile)
		if err != nil {
			return fmt.Errorf("reading alert file %s: %w", alertFile, err)
		}
	} else {
		alertData, err = io.ReadAll(os.Stdin)
		if err != nil {
			return fmt.Errorf("reading alert from stdin: %w", err)
		}
	}

	if len(alertData) == 0 {
		return fmt.Errorf("no alert data provided")
	}

	// Parse the alert.
	var alert model.Alert
	if err := json.Unmarshal(alertData, &alert); err != nil {
		return fmt.Errorf("parsing alert JSON: %w", err)
	}

	// Create the analyzer.
	analyzer, err := agent.NewAlertAnalyzer(cfg, logger)
	if err != nil {
		return fmt.Errorf("creating analyzer: %w", err)
	}

	// Run analysis with a timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	result, err := analyzer.Analyze(ctx, alert)
	if err != nil {
		return fmt.Errorf("analysis failed: %w", err)
	}

	// Print result as formatted JSON.
	output, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("marshalling result: %w", err)
	}

	fmt.Println(string(output))
	return nil
}

// ---------------------------------------------------------------------------
// chat subcommand
// ---------------------------------------------------------------------------

func chatCmd() *cobra.Command {
	var (
		sessionID string
		message   string
	)

	cmd := &cobra.Command{
		Use:   "chat",
		Short: "Interactive multi-turn chat with the V2 analyzer",
		Long: `Send a message to the V2 analyzer for multi-turn conversational analysis.
If --session-id is provided, the message continues an existing session.
Otherwise, a new session is created.

The message can be provided via --message flag or stdin:
  alert-agent chat --message "What caused the OOMKilled event?"
  echo "Analyze this alert" | alert-agent chat`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runChat(sessionID, message)
		},
	}

	cmd.Flags().StringVarP(&sessionID, "session-id", "s", "", "session ID to continue (creates new session if empty)")
	cmd.Flags().StringVarP(&message, "message", "m", "", "message to send (reads from stdin if not specified)")

	return cmd
}

func runChat(sessionID string, message string) error {
	// Load configuration.
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	// Create logger.
	logger, err := buildLogger(logLevel)
	if err != nil {
		return fmt.Errorf("creating logger: %w", err)
	}
	defer logger.Sync() //nolint:errcheck

	// Build V2 config with session enabled (required for chat).
	v2cfg := buildV2Config(logger)
	v2cfg.EnableSession = true // Chat always needs session support.

	// Create V2 analyzer.
	v2Analyzer, err := agent.NewV2Analyzer(cfg, logger, v2cfg)
	if err != nil {
		return fmt.Errorf("creating V2 analyzer: %w", err)
	}

	// Get message from flag or stdin.
	if message == "" {
		// Check if stdin has data (not a terminal).
		stat, _ := os.Stdin.Stat()
		if (stat.Mode() & os.ModeCharDevice) == 0 {
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				return fmt.Errorf("reading message from stdin: %w", err)
			}
			message = strings.TrimSpace(string(data))
		}
	}

	if message == "" {
		return fmt.Errorf("no message provided (use --message flag or pipe to stdin)")
	}

	// Run chat with a timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	result, returnedSessionID, err := v2Analyzer.Chat(ctx, sessionID, message)
	if err != nil {
		return fmt.Errorf("chat failed: %w", err)
	}

	// Print session ID.
	fmt.Fprintf(os.Stderr, "session_id: %s\n", returnedSessionID)

	// Print result.
	if result != nil {
		output, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return fmt.Errorf("marshalling result: %w", err)
		}
		fmt.Println(string(output))
	}

	return nil
}

// ---------------------------------------------------------------------------
// version subcommand
// ---------------------------------------------------------------------------

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("alert-agent %s\n", version)
			fmt.Printf("  commit:  %s\n", commit)
			fmt.Printf("  built:   %s\n", date)
		},
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// buildLogger creates a zap.Logger with the specified log level.
func buildLogger(level string) (*zap.Logger, error) {
	cfg := zap.NewProductionConfig()

	switch strings.ToLower(level) {
	case "debug":
		cfg.Level = zap.NewAtomicLevelAt(zap.DebugLevel)
	case "info":
		cfg.Level = zap.NewAtomicLevelAt(zap.InfoLevel)
	case "warn", "warning":
		cfg.Level = zap.NewAtomicLevelAt(zap.WarnLevel)
	case "error":
		cfg.Level = zap.NewAtomicLevelAt(zap.ErrorLevel)
	default:
		cfg.Level = zap.NewAtomicLevelAt(zap.InfoLevel)
	}

	cfg.EncoderConfig.TimeKey = "timestamp"
	cfg.EncoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder

	return cfg.Build()
}

// printBanner prints the startup banner to stdout.
func printBanner() {
	banner := `
   ___    __              __      ___                _           __
  / _ |  / / ___  ____   / /_    / _ \  ___  ____ _ (_) ___ ___ / /_
 / __ | / / / _ \/ __/  / __/   / ___/ / _ \/ __ '/ // // // _ \/ __/
/_/ |_|/_/  \___/_/     \__/   /_/     \___/\_, / /_/ \_,_/\___/\__/
                                            /___/
`
	fmt.Print(banner)
	fmt.Printf("  Version: %s | Commit: %s | Built: %s\n\n", version, commit, date)
}
