// Package main is the CLI entry point for the alert analysis agent.
// It uses cobra for command structure and internal/config for configuration loading.
//
// V2 features (configured via YAML or overridden with CLI flags):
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
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"k8s.io/client-go/kubernetes"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/agent"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/config"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/model"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/notifier"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/server"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/session"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/tools"
)

// Build-time variables set via ldflags.
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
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
DingTalk). Enable V2 in config.yaml or via --v2 / V2 flags on the serve command.`,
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

V2 features can be enabled in config.yaml or overridden with the flags below.
When V2 mode is active, the server starts with both V1 and V2 API endpoints:
  POST /api/analyze/v2       – RAG-enhanced single alert analysis
  POST /api/analyze/batch    – batch analysis with aggregation
  POST /api/chat             – create a new multi-turn chat session
  POST /api/chat/:session_id – continue a multi-turn conversation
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

// isV2Enabled returns true if any V2 feature is enabled in config or any V2 CLI
// flag was explicitly set.
func isV2Enabled(cmd *cobra.Command, cfg *config.Config) bool {
	if cfg != nil && (cfg.RAG.Enabled || cfg.Session.Enabled || cfg.Aggregator.Enabled || cfg.Notification.Enabled) {
		return true
	}
	if cmd == nil {
		return flagV2 || flagRAGDirs != "" || flagEnableSession || flagEnableAggregator || flagNotifier != ""
	}
	flags := cmd.Flags()
	if flags.Changed("v2") && flagV2 {
		return true
	}
	if flags.Changed("rag-dirs") && strings.TrimSpace(flagRAGDirs) != "" {
		return true
	}
	if flags.Changed("enable-session") && flagEnableSession {
		return true
	}
	if flags.Changed("enable-aggregator") && flagEnableAggregator {
		return true
	}
	if flags.Changed("notifier") && strings.TrimSpace(flagNotifier) != "" {
		return true
	}
	return false
}

// buildV2Config builds agent.V2Config using agent.ToV2Config(cfg) as the baseline
// and applies explicit CLI flag overrides only when cmd.Flags().Changed(...) is true.
func buildV2Config(cmd *cobra.Command, cfg *config.Config, logger *zap.Logger) (agent.V2Config, error) {
	v2cfg := agent.ToV2Config(cfg)

	if cmd == nil {
		return v2cfg, nil
	}
	flags := cmd.Flags()

	// --v2 enables core V2 capabilities when not already enabled in YAML, while
	// preserving YAML directory/store/window/notifier settings.
	if flags.Changed("v2") && flagV2 {
		if !flags.Changed("enable-session") && !v2cfg.EnableSession {
			v2cfg.EnableSession = true
		}
		if !flags.Changed("enable-aggregator") && !v2cfg.EnableAggregator {
			v2cfg.EnableAggregator = true
		}
	}

	if flags.Changed("rag-dirs") {
		var dirs []string
		for _, d := range strings.Split(flagRAGDirs, ",") {
			if trimmed := strings.TrimSpace(d); trimmed != "" {
				dirs = append(dirs, trimmed)
			}
		}
		v2cfg.EnableRAG = len(dirs) > 0
		v2cfg.RAGDirs = dirs
		logger.Info("V2 RAG overridden by CLI flag", zap.Strings("dirs", dirs))
	}

	if flags.Changed("enable-session") {
		v2cfg.EnableSession = flagEnableSession
		logger.Info("V2 session overridden by CLI flag", zap.Bool("enabled", flagEnableSession))
	}

	if flags.Changed("enable-aggregator") {
		v2cfg.EnableAggregator = flagEnableAggregator
		logger.Info("V2 aggregator overridden by CLI flag", zap.Bool("enabled", flagEnableAggregator))
	}

	if flags.Changed("aggregator-window") {
		v2cfg.AggregatorWindow = flagAggregatorWindow
		logger.Info("V2 aggregator window overridden by CLI flag", zap.Duration("window", flagAggregatorWindow))
	}

	if flags.Changed("notifier") {
		notifierConfigs, err := parseNotifierFlag(flagNotifier)
		if err != nil {
			return agent.V2Config{}, fmt.Errorf("invalid --notifier flag: %w", err)
		}
		v2cfg.EnableNotifier = len(notifierConfigs) > 0
		v2cfg.NotifierConfigs = notifierConfigs
		logger.Info("V2 notifiers overridden by CLI flag", zap.Int("count", len(notifierConfigs)))
	}

	return v2cfg, nil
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

	// Load and validate configuration.
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if err := cfg.ValidateLLM(); err != nil {
		return fmt.Errorf("validating LLM config: %w", err)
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

	k8sClient, err := initKubernetesClient(cfg, logger)
	if err != nil {
		return err
	}

	var (
		srv      *server.Server
		cleanups []func()
	)
	defer func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}()

	if isV2Enabled(cmd, cfg) {
		logger.Info("V2 mode enabled, initializing V2 analyzer...")
		v2cfg, err := buildV2Config(cmd, cfg, logger)
		if err != nil {
			return err
		}
		v2cfg.KubernetesClient = k8sClient

		var sessionStore session.Store
		if v2cfg.EnableSession {
			sessionStore, err = agent.NewSessionStore(v2cfg, logger)
			if err != nil {
				return fmt.Errorf("creating session store: %w", err)
			}
			v2cfg.SessionStore = sessionStore
			if closer, ok := sessionStore.(io.Closer); ok {
				cleanups = append(cleanups, func() {
					if closeErr := closer.Close(); closeErr != nil {
						logger.Warn("failed to close session store", zap.Error(closeErr))
					}
				})
			}
		}

		// Construct V2 analyzer once; it shares a single ChatModel and tool set
		// internally and satisfies both server.Analyzer and server.V2Analyzer.
		v2Analyzer, err := agent.NewV2Analyzer(cfg, logger, v2cfg)
		if err != nil {
			return fmt.Errorf("creating V2 analyzer: %w", err)
		}
		if closer, ok := v2Analyzer.(io.Closer); ok {
			cleanups = append(cleanups, func() {
				if closeErr := closer.Close(); closeErr != nil {
					logger.Warn("failed to close V2 analyzer", zap.Error(closeErr))
				}
			})
		}

		srv = server.NewV2(v2Analyzer, v2Analyzer, sessionStore, logger, serverCfg)
	} else {
		// V1-only mode (backward compatible).
		analyzer, err := agent.NewAlertAnalyzer(cfg, logger, agent.WithKubernetesClient(k8sClient))
		if err != nil {
			return fmt.Errorf("creating analyzer: %w", err)
		}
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

	if sc.Addr != "" {
		cfg.Addr = sc.Addr
		cfg.Port = strings.TrimPrefix(sc.Addr, ":")
	}

	if sc.WebhookPath != "" {
		cfg.WebhookPath = sc.WebhookPath
	}

	if sc.Timeout > 0 {
		cfg.ReadTimeout = sc.Timeout
		cfg.AnalysisTimeout = sc.Timeout
		// Ensure WriteTimeout never cuts off long-running batch analyses.
		minWrite := sc.Timeout + 15*time.Second
		if cfg.WriteTimeout < minWrite {
			cfg.WriteTimeout = minWrite
		}
	}

	cfg.Auth = server.AuthConfig{
		Enabled: sc.Auth.Enabled,
		APIKey:  sc.Auth.APIKey,
	}
	cfg.WebhookAuth = server.WebhookAuthConfig{
		Enabled:      sc.WebhookAuth.Enabled,
		SharedSecret: sc.WebhookAuth.SharedSecret,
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
	if err := cfg.ValidateLLM(); err != nil {
		return fmt.Errorf("validating LLM config: %w", err)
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

	k8sClient, err := initKubernetesClient(cfg, logger)
	if err != nil {
		return err
	}

	// Create the analyzer.
	analyzer, err := agent.NewAlertAnalyzer(cfg, logger, agent.WithKubernetesClient(k8sClient))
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
		alertID   string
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
			return runChat(cmd, sessionID, alertID, message)
		},
	}

	cmd.Flags().StringVarP(&sessionID, "session-id", "s", "", "session ID to continue (creates new session if empty)")
	cmd.Flags().StringVar(&alertID, "alert-id", "", "optional alert ID to associate with a newly created session")
	cmd.Flags().StringVarP(&message, "message", "m", "", "message to send (reads from stdin if not specified)")

	return cmd
}

func runChat(cmd *cobra.Command, sessionID, alertID, message string) error {
	// Load configuration.
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if err := cfg.ValidateLLM(); err != nil {
		return fmt.Errorf("validating LLM config: %w", err)
	}

	// Create logger.
	logger, err := buildLogger(logLevel)
	if err != nil {
		return fmt.Errorf("creating logger: %w", err)
	}
	defer logger.Sync() //nolint:errcheck

	// Build V2 config from YAML baseline with session enabled (required for chat).
	v2cfg, err := buildV2Config(cmd, cfg, logger)
	if err != nil {
		return err
	}
	v2cfg.EnableSession = true

	k8sClient, err := initKubernetesClient(cfg, logger)
	if err != nil {
		return err
	}
	v2cfg.KubernetesClient = k8sClient

	// Create V2 analyzer.
	v2Analyzer, err := agent.NewV2Analyzer(cfg, logger, v2cfg)
	if err != nil {
		return fmt.Errorf("creating V2 analyzer: %w", err)
	}
	if closer, ok := v2Analyzer.(io.Closer); ok {
		defer func() {
			if closeErr := closer.Close(); closeErr != nil {
				logger.Warn("failed to close V2 analyzer", zap.Error(closeErr))
			}
		}()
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

	if alertID != "" {
		ctx = session.ContextWithAlertID(ctx, alertID)
	}

	resp, err := v2Analyzer.Chat(ctx, sessionID, message)
	if err != nil {
		return fmt.Errorf("chat failed: %w", err)
	}

	// Print session ID to stderr so callers can capture it for follow-up turns.
	fmt.Fprintf(os.Stderr, "session_id: %s\n", resp.SessionID)

	// Print structured analysis if present, otherwise print the natural-language reply.
	if resp.Analysis != nil {
		output, err := json.MarshalIndent(resp.Analysis, "", "  ")
		if err != nil {
			return fmt.Errorf("marshalling result: %w", err)
		}
		fmt.Println(string(output))
	} else {
		fmt.Println(resp.Reply)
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
			fmt.Printf("  built:   %s\n", buildDate)
		},
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// initKubernetesClient builds a real read-only kubernetes.Interface when
// cfg.Kubernetes.Enabled is true. Initialization failures fail fast without
// falling back to mock data.
func initKubernetesClient(cfg *config.Config, logger *zap.Logger) (kubernetes.Interface, error) {
	if cfg == nil || !cfg.Kubernetes.Enabled {
		return nil, nil
	}
	client, err := tools.NewKubernetesClient(tools.KubernetesConfig{
		Enabled:    cfg.Kubernetes.Enabled,
		Kubeconfig: cfg.Kubernetes.Kubeconfig,
		InCluster:  cfg.Kubernetes.InCluster,
		Namespace:  cfg.Kubernetes.Namespace,
		Timeout:    cfg.Kubernetes.Timeout,
		MaxItems:   cfg.Kubernetes.MaxItems,
		AllowMock:  cfg.Kubernetes.AllowMock,
	})
	if err != nil {
		return nil, fmt.Errorf("initializing kubernetes client: %w", err)
	}
	logger.Info("kubernetes read-only client initialized",
		zap.Bool("in_cluster", cfg.Kubernetes.InCluster),
		zap.String("default_namespace", cfg.Kubernetes.Namespace),
		zap.Duration("timeout", cfg.Kubernetes.Timeout),
		zap.Int("max_items", cfg.Kubernetes.MaxItems),
	)
	return client, nil
}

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
	fmt.Printf("  Version: %s | Commit: %s | Built: %s\n\n", version, commit, buildDate)
}
