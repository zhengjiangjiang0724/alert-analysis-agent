package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cloudwego/eino/adk"
	einomodel "github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/aggregator"
	"github.com/sre/alert-analysis-agent/internal/config"
	"github.com/sre/alert-analysis-agent/internal/model"
	"github.com/sre/alert-analysis-agent/internal/notifier"
	"github.com/sre/alert-analysis-agent/internal/rag"
	"github.com/sre/alert-analysis-agent/internal/session"
)

// V2Analyzer extends the base Analyzer interface with RAG, multi-turn conversation,
// alert aggregation, and notification capabilities.
type V2Analyzer interface {
	// Analyze processes a single alert through the LLM agent.
	Analyze(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error)

	// AnalyzeWithRAG performs analysis enhanced with historical case retrieval.
	AnalyzeWithRAG(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error)

	// Chat continues (or creates when sessionID is empty) a multi-turn conversation.
	Chat(ctx context.Context, sessionID string, userMessage string) (*model.ChatResponse, error)

	// AnalyzeBatch processes multiple alerts with aggregation and storm detection.
	AnalyzeBatch(ctx context.Context, alerts []model.Alert) ([]model.AnalysisResult, []aggregator.AlertGroup, error)

	// Notify sends analysis results to configured notification channels.
	Notify(ctx context.Context, result *model.AnalysisResult) error
}

// AlertAnalyzerV2 implements V2Analyzer with full feature set.
type AlertAnalyzerV2 struct {
	base         Analyzer
	cfg          *config.Config
	logger       *zap.Logger
	chatModel    einomodel.ToolCallingChatModel
	baseTools    []tool.BaseTool
	retriever    rag.Retriever
	sessionStore session.Store
	aggregator   aggregator.Aggregator
	notifier     notifier.Notifier
	runner       *adk.Runner
}

// Analyze processes a single alert through the base V1 analyzer.
func (v2 *AlertAnalyzerV2) Analyze(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error) {
	return v2.base.Analyze(ctx, alert)
}

// SessionStore returns the session.Store used by this V2 analyzer (nil if disabled).
func (v2 *AlertAnalyzerV2) SessionStore() session.Store {
	return v2.sessionStore
}

// V2Config holds V2-specific configuration.
type V2Config struct {
	EnableRAG           bool
	EnableSession       bool
	EnableAggregator    bool
	EnableNotifier      bool
	RAGDirs             []string
	RAGCacheTTL         time.Duration
	SessionStoreType    string
	SessionDir          string
	SessionTTL          time.Duration
	SessionMaxSessions  int
	SessionStore        session.Store
	NotifierConfigs     []notifier.Config
	AggregatorWindow    time.Duration
	AggregatorMinAlerts int
}

// ToV2Config converts a config.Config to a V2Config for use with NewV2Analyzer.
// This is defined here (in the agent package) rather than in the config package
// to avoid a circular import (agent already imports config).
func ToV2Config(cfg *config.Config) V2Config {
	return V2Config{
		EnableRAG:           cfg.RAG.Enabled,
		EnableSession:       cfg.Session.Enabled,
		EnableAggregator:    cfg.Aggregator.Enabled,
		EnableNotifier:      cfg.Notification.Enabled,
		RAGDirs:             append([]string(nil), cfg.RAG.Directories...),
		RAGCacheTTL:         cfg.RAG.CacheTTL,
		SessionStoreType:    cfg.Session.Store,
		SessionDir:          cfg.Session.Directory,
		SessionTTL:          cfg.Session.TTL,
		SessionMaxSessions:  cfg.Session.MaxSessions,
		NotifierConfigs:     cfg.ToNotifierConfigs(),
		AggregatorWindow:    cfg.Aggregator.WindowDuration,
		AggregatorMinAlerts: cfg.Aggregator.MinAlertsForEscalation,
	}
}

// NewSessionStore constructs a session.Store from V2Config so callers (such as
// main.go) can inject the exact same store instance into both AlertAnalyzerV2
// and server.NewV2.
func NewSessionStore(v2cfg V2Config, logger *zap.Logger) (session.Store, error) {
	if v2cfg.SessionStore != nil {
		return v2cfg.SessionStore, nil
	}

	if logger == nil {
		logger = zap.NewNop()
	}

	useFileStore := v2cfg.SessionStoreType == "file" || (v2cfg.SessionStoreType == "" && v2cfg.SessionDir != "")
	if useFileStore {
		dir := v2cfg.SessionDir
		if dir == "" {
			dir = "./sessions"
		}
		store, err := session.NewFileStore(dir, session.WithFileStoreLogger(logger))
		if err != nil {
			return nil, fmt.Errorf("failed to create file session store: %w", err)
		}
		return store, nil
	}

	var opts []session.MemoryStoreOption
	opts = append(opts, session.WithLogger(logger))
	if v2cfg.SessionTTL > 0 {
		opts = append(opts, session.WithTTL(v2cfg.SessionTTL))
	}
	if v2cfg.SessionMaxSessions > 0 {
		opts = append(opts, session.WithMaxSessions(v2cfg.SessionMaxSessions))
	}
	return session.NewMemoryStore(opts...), nil
}

// NewV2Analyzer creates a V2 analyzer with optional features enabled.
// It constructs the LLM chat model and base tools once and shares them across
// both the base analyzer and the V2 RAG runner.
func NewV2Analyzer(cfg *config.Config, logger *zap.Logger, v2cfg V2Config) (V2Analyzer, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config must not be nil")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger must not be nil")
	}

	ctx := context.Background()
	chatModel, err := buildChatModel(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create chat model: %w", err)
	}

	baseTools, err := buildBaseTools(cfg, logger)
	if err != nil {
		return nil, err
	}

	return NewV2AnalyzerWithModel(cfg, logger, v2cfg, chatModel, baseTools)
}

// NewV2AnalyzerWithModel creates an AlertAnalyzerV2 using caller-supplied
// ChatModel and tool dependencies, sharing them cleanly with the base analyzer.
func NewV2AnalyzerWithModel(
	cfg *config.Config,
	logger *zap.Logger,
	v2cfg V2Config,
	chatModel einomodel.ToolCallingChatModel,
	baseTools []tool.BaseTool,
) (*AlertAnalyzerV2, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config must not be nil")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger must not be nil")
	}
	if chatModel == nil {
		return nil, fmt.Errorf("chat model must not be nil")
	}

	logger.Info("initializing V2 alert analyzer",
		zap.Bool("rag_enabled", v2cfg.EnableRAG),
		zap.Bool("session_enabled", v2cfg.EnableSession),
		zap.Bool("aggregator_enabled", v2cfg.EnableAggregator),
		zap.Bool("notifier_enabled", v2cfg.EnableNotifier),
	)

	if baseTools == nil {
		var err error
		baseTools, err = buildBaseTools(cfg, logger)
		if err != nil {
			return nil, err
		}
	}

	// Build base V1 analyzer reusing the exact same chatModel and baseTools.
	base, err := NewAlertAnalyzerWithModel(cfg, logger, chatModel, baseTools)
	if err != nil {
		return nil, fmt.Errorf("failed to create base analyzer: %w", err)
	}

	v2 := &AlertAnalyzerV2{
		base:      base,
		cfg:       cfg,
		logger:    logger,
		chatModel: chatModel,
		baseTools: baseTools,
	}

	// Initialize RAG retriever if enabled.
	if v2cfg.EnableRAG && len(v2cfg.RAGDirs) > 0 {
		logger.Info("initializing RAG retriever", zap.Strings("dirs", v2cfg.RAGDirs))
		retriever, err := rag.NewFileRetriever(v2cfg.RAGDirs[0], logger)
		if err != nil {
			return nil, fmt.Errorf("failed to create RAG retriever: %w", err)
		}
		for _, dir := range v2cfg.RAGDirs[1:] {
			if err := retriever.AddDir(dir); err != nil {
				logger.Warn("failed to add RAG directory", zap.String("dir", dir), zap.Error(err))
			}
		}
		v2.retriever = retriever
	}

	// Initialize or reuse session store if enabled.
	if v2cfg.SessionStore != nil {
		v2.sessionStore = v2cfg.SessionStore
	} else if v2cfg.EnableSession {
		logger.Info("initializing session store")
		store, err := NewSessionStore(v2cfg, logger)
		if err != nil {
			return nil, err
		}
		v2.sessionStore = store
	}

	// Initialize aggregator if enabled.
	if v2cfg.EnableAggregator {
		logger.Info("initializing alert aggregator", zap.Duration("window", v2cfg.AggregatorWindow))
		window := v2cfg.AggregatorWindow
		if window == 0 {
			window = 5 * time.Minute
		}
		v2.aggregator = aggregator.NewSlidingWindowAggregator(window, logger)
	}

	// Initialize notifier if enabled.
	if v2cfg.EnableNotifier && len(v2cfg.NotifierConfigs) > 0 {
		logger.Info("initializing notifiers", zap.Int("count", len(v2cfg.NotifierConfigs)))
		var notifiers []notifier.Notifier
		for _, ncfg := range v2cfg.NotifierConfigs {
			if !ncfg.Enabled {
				continue
			}
			n, err := notifier.NewNotifier(ncfg)
			if err != nil {
				logger.Warn("failed to create notifier", zap.String("platform", ncfg.Platform), zap.Error(err))
				continue
			}
			notifiers = append(notifiers, n)
		}
		if len(notifiers) > 0 {
			v2.notifier = notifier.NewMultiNotifier(notifiers...)
		}
	}

	// Build V2 runner with RAG tool reusing the shared chatModel and baseTools.
	if v2.retriever != nil {
		if err := v2.buildV2Runner(); err != nil {
			return nil, fmt.Errorf("failed to build V2 runner: %w", err)
		}
	}

	return v2, nil
}

// buildV2Runner creates an ADK runner with the RAG tool appended, reusing the
// shared chatModel and baseTools without duplicating client initialization.
func (v2 *AlertAnalyzerV2) buildV2Runner() error {
	ctx := context.Background()

	ragTool, err := rag.NewRetrieverTool(v2.retriever)
	if err != nil {
		return fmt.Errorf("failed to create RAG retriever tool: %w", err)
	}

	allTools := make([]tool.BaseTool, 0, len(v2.baseTools)+1)
	allTools = append(allTools, v2.baseTools...)
	allTools = append(allTools, ragTool)

	instruction := buildSystemInstruction(
		v2.cfg,
		"## 历史案例检索\n使用 search_historical_cases 工具检索相似的历史告警和故障案例，参考过去的根因分析和处置方案。",
	)

	runner, err := newChatModelRunner(
		ctx,
		"alert_analyzer_v2",
		"SRE alert analysis agent with RAG and multi-turn support",
		instruction,
		v2.chatModel,
		allTools,
	)
	if err != nil {
		return fmt.Errorf("failed to create V2 chat model agent: %w", err)
	}

	v2.runner = runner
	return nil
}

// chatRunner safely resolves the ADK runner for multi-turn chat without an
// unchecked concrete type assertion.
func (v2 *AlertAnalyzerV2) chatRunner() (*adk.Runner, error) {
	if v2.runner != nil {
		return v2.runner, nil
	}
	if rp, ok := v2.base.(runnerProvider); ok && rp.getRunner() != nil {
		return rp.getRunner(), nil
	}
	return nil, fmt.Errorf("chat runner not available for configured base analyzer")
}

// getOrCreateSession loads an existing session or creates a new one when
// sessionID is empty or not yet present in the store.
func (v2 *AlertAnalyzerV2) getOrCreateSession(ctx context.Context, sessionID string) (*session.Session, error) {
	alertID := session.AlertIDFromContext(ctx)

	if sessionID == "" {
		return v2.sessionStore.Create(ctx, session.NewSession(alertID))
	}

	if err := session.ValidateSessionID(sessionID); err != nil {
		return nil, err
	}

	sess, err := v2.sessionStore.Get(ctx, sessionID)
	if err == nil {
		return sess, nil
	}

	if errors.Is(err, session.ErrSessionNotFound) {
		newSess := session.NewSession(alertID)
		newSess.ID = sessionID
		return v2.sessionStore.Create(ctx, newSess)
	}

	return nil, fmt.Errorf("failed to get session: %w", err)
}

// AnalyzeWithRAG performs analysis with RAG enhancement.
func (v2 *AlertAnalyzerV2) AnalyzeWithRAG(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error) {
	if v2.runner == nil {
		// Fallback to V1 if RAG not available.
		return v2.base.Analyze(ctx, alert)
	}

	v2.logger.Info("starting V2 RAG-enhanced analysis",
		zap.String("alert_name", alert.AlertName),
		zap.String("severity", alert.Severity),
	)

	// Apply timeout.
	analysisTimeout := 180 * time.Second
	if v2.cfg.Server.Timeout > 0 {
		analysisTimeout = v2.cfg.Server.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, analysisTimeout)
	defer cancel()

	// Build prompt with RAG instruction.
	prompt := buildAlertPrompt(&alert)
	prompt += "\n\n请先使用 search_historical_cases 工具检索相似的历史案例，然后结合历史信息进行分析。"

	// Run V2 agent.
	events := v2.runner.Run(ctx, []adk.Message{schema.UserMessage(prompt)})

	lastContent, err := collectAgentResponse(ctx, events)
	if err != nil {
		v2.logger.Warn("V2 RAG agent execution failed",
			zap.String("alert_name", alert.AlertName),
			zap.Error(err),
		)
		return nil, fmt.Errorf("V2 RAG analysis failed for alert %s: %w", alert.AlertName, err)
	}

	result, err := parseAnalysisResponse(lastContent)
	if err != nil {
		result = &model.AnalysisResult{
			SeverityAssessment:  "V2 分析完成（非结构化输出）",
			RootCauseHypothesis: "无法从 LLM 输出中解析结构化 JSON",
			RelatedMetrics:      []string{},
			SuggestedActions:    []string{lastContent},
			ConfidenceScore:     0.3,
		}
	}

	result.Alert = &alert
	result.AnalysisTime = time.Now()
	result.RawLLMOutput = lastContent

	v2.logger.Info("V2 RAG analysis complete",
		zap.String("alert_name", alert.AlertName),
		zap.Float64("confidence_score", result.ConfidenceScore),
	)

	return result, nil
}

// Chat continues a multi-turn conversation or creates a new session when
// sessionID is empty. Natural-language replies are always returned in
// ChatResponse.Reply, while structured JSON answers also populate Analysis.
func (v2 *AlertAnalyzerV2) Chat(ctx context.Context, sessionID string, userMessage string) (*model.ChatResponse, error) {
	if v2.sessionStore == nil {
		return nil, fmt.Errorf("session store not enabled")
	}

	runner, err := v2.chatRunner()
	if err != nil {
		return nil, err
	}

	v2.logger.Info("processing chat message",
		zap.String("session_id", sessionID),
		zap.Int("message_length", len(userMessage)),
	)

	// Get existing session or create a new one.
	sess, err := v2.getOrCreateSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}

	// Add user message and prepare full conversation history for the agent.
	sess.AddUserMessage(userMessage)
	userMsg := sess.Messages[len(sess.Messages)-1]
	messages := sess.ToEinoMessages()

	chatTimeout := 120 * time.Second
	if v2.cfg != nil && v2.cfg.Server.Timeout > 0 {
		chatTimeout = v2.cfg.Server.Timeout
	}
	runCtx, cancel := context.WithTimeout(ctx, chatTimeout)
	defer cancel()

	events := runner.Run(runCtx, messages)

	reply, err := collectAgentResponse(runCtx, events)
	if err != nil {
		return nil, fmt.Errorf("chat agent failed: %w", err)
	}

	// Add assistant response to session and persist both messages.
	sess.AddAssistantMessage(reply)
	assistantMsg := sess.Messages[len(sess.Messages)-1]

	if err := v2.sessionStore.Append(ctx, sess.ID, userMsg); err != nil {
		return nil, fmt.Errorf("failed to persist user message: %w", err)
	}
	if err := v2.sessionStore.Append(ctx, sess.ID, assistantMsg); err != nil {
		return nil, fmt.Errorf("failed to persist assistant message: %w", err)
	}

	// Opportunistically parse structured analysis JSON if present; preserve Reply regardless.
	var analysis *model.AnalysisResult
	if parsed, parseErr := parseAnalysisResponse(reply); parseErr == nil {
		parsed.AnalysisTime = time.Now()
		parsed.RawLLMOutput = reply
		analysis = parsed
	}

	v2.logger.Info("chat response complete",
		zap.String("session_id", sess.ID),
		zap.Int("response_length", len(reply)),
	)

	return &model.ChatResponse{
		SessionID: sess.ID,
		Reply:     reply,
		Analysis:  analysis,
	}, nil
}

// AnalyzeBatch processes multiple alerts with aggregation.
func (v2 *AlertAnalyzerV2) AnalyzeBatch(ctx context.Context, alerts []model.Alert) ([]model.AnalysisResult, []aggregator.AlertGroup, error) {
	v2.logger.Info("starting batch analysis", zap.Int("alert_count", len(alerts)))

	var groups []aggregator.AlertGroup

	// Aggregate alerts if enabled.
	if v2.aggregator != nil {
		var err error
		groups, err = v2.aggregator.Aggregate(ctx, alerts)
		if err != nil {
			v2.logger.Warn("aggregation failed, proceeding without", zap.Error(err))
		} else {
			v2.logger.Info("alerts aggregated",
				zap.Int("input_count", len(alerts)),
				zap.Int("group_count", len(groups)),
			)
		}
	}

	// Analyze each alert (or group representative).
	var results []model.AnalysisResult
	alertsToAnalyze := alerts
	if len(groups) > 0 {
		// Use first alert from each group as representative.
		alertsToAnalyze = make([]model.Alert, 0, len(groups))
		for _, g := range groups {
			if len(g.Alerts) > 0 {
				alertsToAnalyze = append(alertsToAnalyze, g.Alerts[0])
			}
		}
	}

	for _, alert := range alertsToAnalyze {
		var result *model.AnalysisResult
		var err error

		if v2.retriever != nil {
			result, err = v2.AnalyzeWithRAG(ctx, alert)
		} else {
			result, err = v2.Analyze(ctx, alert)
		}

		if err != nil {
			v2.logger.Warn("analysis failed for alert",
				zap.String("alert_name", alert.AlertName),
				zap.Error(err),
			)
			continue
		}

		results = append(results, *result)

		// Send notification if enabled.
		if v2.notifier != nil {
			if err := v2.notifier.Send(ctx, result); err != nil {
				v2.logger.Warn("notification failed",
					zap.String("alert_name", alert.AlertName),
					zap.Error(err),
				)
			}
		}
	}

	v2.logger.Info("batch analysis complete",
		zap.Int("analyzed_count", len(results)),
		zap.Int("group_count", len(groups)),
	)

	return results, groups, nil
}

// Notify sends analysis result to configured notification channels.
func (v2 *AlertAnalyzerV2) Notify(ctx context.Context, result *model.AnalysisResult) error {
	if v2.notifier == nil {
		return fmt.Errorf("notifier not enabled")
	}
	return v2.notifier.Send(ctx, result)
}

// Helper to convert session.Message to schema.Message.
func sessionMessageToSchema(msg session.Message) *schema.Message {
	switch msg.Role {
	case "user":
		return schema.UserMessage(msg.Content)
	case "assistant":
		return schema.AssistantMessage(msg.Content, nil)
	case "tool":
		return schema.ToolMessage(msg.Content, "")
	default:
		return schema.UserMessage(msg.Content)
	}
}

// MarshalJSON for AlertGroup summary.
func marshalGroupSummary(groups []aggregator.AlertGroup) ([]byte, error) {
	type summary struct {
		GroupID   string `json:"group_id"`
		Pattern   string `json:"pattern"`
		Severity  string `json:"severity"`
		Count     int    `json:"count"`
		StartTime string `json:"start_time"`
		EndTime   string `json:"end_time"`
	}

	summaries := make([]summary, len(groups))
	for i, g := range groups {
		summaries[i] = summary{
			GroupID:   g.GroupID,
			Pattern:   g.Pattern,
			Severity:  g.Severity,
			Count:     g.Count,
			StartTime: g.StartTime.Format(time.RFC3339),
			EndTime:   g.EndTime.Format(time.RFC3339),
		}
	}

	return json.Marshal(summaries)
}
