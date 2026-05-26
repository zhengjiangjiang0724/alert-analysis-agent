package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/aggregator"
	"github.com/sre/alert-analysis-agent/internal/config"
	"github.com/sre/alert-analysis-agent/internal/model"
	"github.com/sre/alert-analysis-agent/internal/notifier"
	"github.com/sre/alert-analysis-agent/internal/rag"
	"github.com/sre/alert-analysis-agent/internal/session"
	"github.com/sre/alert-analysis-agent/internal/tools"
)

// V2Analyzer extends the base Analyzer interface with RAG, multi-turn conversation,
// alert aggregation, and notification capabilities.
type V2Analyzer interface {
	// Analyze processes a single alert through the LLM agent.
	Analyze(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error)

	// AnalyzeWithRAG performs analysis enhanced with historical case retrieval.
	AnalyzeWithRAG(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error)

	// Chat continues a multi-turn conversation about an alert.
	Chat(ctx context.Context, sessionID string, userMessage string) (*model.AnalysisResult, string, error)

	// AnalyzeBatch processes multiple alerts with aggregation and storm detection.
	AnalyzeBatch(ctx context.Context, alerts []model.Alert) ([]model.AnalysisResult, []aggregator.AlertGroup, error)

	// Notify sends analysis results to configured notification channels.
	Notify(ctx context.Context, result *model.AnalysisResult) error
}

// AlertAnalyzerV2 implements V2Analyzer with full feature set.
type AlertAnalyzerV2 struct {
	base        Analyzer // V1 analyzer interface
	cfg         *config.Config
	logger      *zap.Logger
	retriever   rag.Retriever
	sessionStore session.Store
	aggregator  aggregator.Aggregator
	notifier    notifier.Notifier
	runner      *adk.Runner
}

// Analyze processes a single alert through the base V1 analyzer.
func (v2 *AlertAnalyzerV2) Analyze(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error) {
	return v2.base.Analyze(ctx, alert)
}

// V2Config holds V2-specific configuration.
type V2Config struct {
	EnableRAG       bool
	EnableSession   bool
	EnableAggregator bool
	EnableNotifier  bool
	RAGDirs         []string
	SessionDir      string
	NotifierConfigs []notifier.Config
	AggregatorWindow time.Duration
}

// ToV2Config converts a config.Config to a V2Config for use with NewV2Analyzer.
// This is defined here (in the agent package) rather than in the config package
// to avoid a circular import (agent already imports config).
func ToV2Config(cfg *config.Config) V2Config {
	return V2Config{
		EnableRAG:        cfg.RAG.Enabled,
		EnableSession:    cfg.Session.Enabled,
		EnableAggregator: cfg.Aggregator.Enabled,
		EnableNotifier:   cfg.Notification.Enabled,
		RAGDirs:          cfg.RAG.Directories,
		SessionDir:       cfg.Session.Directory,
		NotifierConfigs:  cfg.ToNotifierConfigs(),
		AggregatorWindow: cfg.Aggregator.WindowDuration,
	}
}

// NewV2Analyzer creates a V2 analyzer with optional features enabled.
func NewV2Analyzer(cfg *config.Config, logger *zap.Logger, v2cfg V2Config) (V2Analyzer, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config must not be nil")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger must not be nil")
	}

	logger.Info("initializing V2 alert analyzer",
		zap.Bool("rag_enabled", v2cfg.EnableRAG),
		zap.Bool("session_enabled", v2cfg.EnableSession),
		zap.Bool("aggregator_enabled", v2cfg.EnableAggregator),
		zap.Bool("notifier_enabled", v2cfg.EnableNotifier),
	)

	// Create base V1 analyzer.
	base, err := NewAlertAnalyzer(cfg, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to create base analyzer: %w", err)
	}

	v2 := &AlertAnalyzerV2{
		base:   base,
		cfg:    cfg,
		logger: logger,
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

	// Initialize session store if enabled.
	if v2cfg.EnableSession {
		logger.Info("initializing session store")
		if v2cfg.SessionDir != "" {
			store, err := session.NewFileStore(v2cfg.SessionDir)
			if err != nil {
				return nil, fmt.Errorf("failed to create file session store: %w", err)
			}
			v2.sessionStore = store
		} else {
			v2.sessionStore = session.NewMemoryStore()
		}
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

	// Build V2 runner with RAG tool if available.
	if v2.retriever != nil {
		if err := v2.buildV2Runner(); err != nil {
			return nil, fmt.Errorf("failed to build V2 runner: %w", err)
		}
	}

	return v2, nil
}

// buildV2Runner creates a new ADK runner with RAG tool added.
func (v2 *AlertAnalyzerV2) buildV2Runner() error {
	ctx := context.Background()

	chatModel, err := openai.NewChatModel(ctx, &openai.ChatModelConfig{
		APIKey:  v2.cfg.LLM.APIKey,
		BaseURL: v2.cfg.LLM.BaseURL,
		Model:   v2.cfg.LLM.Model,
	})
	if err != nil {
		return fmt.Errorf("failed to create chat model: %w", err)
	}

	// Initialize tools.
	promTool, err := tools.NewPrometheusQueryTool()
	if err != nil {
		return fmt.Errorf("failed to create prometheus query tool: %w", err)
	}

	k8sTool, err := tools.NewKubernetesQueryTool()
	if err != nil {
		return fmt.Errorf("failed to create kubernetes query tool: %w", err)
	}

	runbookTool, err := tools.NewRunbookLookupTool()
	if err != nil {
		return fmt.Errorf("failed to create runbook lookup tool: %w", err)
	}

	ragTool, err := rag.NewRetrieverTool(v2.retriever)
	if err != nil {
		return fmt.Errorf("failed to create RAG retriever tool: %w", err)
	}

	allTools := []tool.BaseTool{promTool, k8sTool, runbookTool, ragTool}

	agent, err := adk.NewChatModelAgent(ctx, &adk.ChatModelAgentConfig{
		Name:        "alert_analyzer_v2",
		Description: "SRE alert analysis agent with RAG and multi-turn support",
		Instruction: analysisInstruction + "\n\n## 历史案例检索\n使用 search_historical_cases 工具检索相似的历史告警和故障案例，参考过去的根因分析和处置方案。",
		Model:       chatModel,
		ToolsConfig: adk.ToolsConfig{
			ToolsNodeConfig: compose.ToolsNodeConfig{
				Tools: allTools,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("failed to create V2 chat model agent: %w", err)
	}

	v2.runner = adk.NewRunner(ctx, adk.RunnerConfig{Agent: agent})
	return nil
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
	events := v2.runner.Run(ctx, []adk.Message{{
		Role:    "user",
		Content: prompt,
	}})

	var lastContent string
	for {
		event, ok := events.Next()
		if !ok {
			break
		}
		if event.Output != nil && event.Output.MessageOutput != nil {
			msg, err := event.Output.MessageOutput.GetMessage()
			if err == nil && msg.Content != "" {
				lastContent = msg.Content
			}
		}
	}

	if lastContent == "" {
		return nil, fmt.Errorf("V2 agent returned empty response")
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

// Chat continues a multi-turn conversation about an alert.
func (v2 *AlertAnalyzerV2) Chat(ctx context.Context, sessionID string, userMessage string) (*model.AnalysisResult, string, error) {
	if v2.sessionStore == nil {
		return nil, "", fmt.Errorf("session store not enabled")
	}

	v2.logger.Info("processing chat message",
		zap.String("session_id", sessionID),
		zap.Int("message_length", len(userMessage)),
	)

	// Get or create session.
	sess, err := v2.sessionStore.Get(ctx, sessionID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to get session: %w", err)
	}

	// Add user message.
	sess.AddUserMessage(userMessage)

	// Build conversation history for the agent.
	messages := sess.ToEinoMessages()

	// Run agent with conversation history.
	var runner *adk.Runner
	if v2.runner != nil {
		runner = v2.runner
	} else {
		runner = v2.base.(*AlertAnalyzer).runner
	}

	events := runner.Run(ctx, messages)

	var lastContent string
	for {
		event, ok := events.Next()
		if !ok {
			break
		}
		if event.Output != nil && event.Output.MessageOutput != nil {
			msg, err := event.Output.MessageOutput.GetMessage()
			if err == nil && msg.Content != "" {
				lastContent = msg.Content
			}
		}
	}

	if lastContent == "" {
		return nil, sessionID, fmt.Errorf("agent returned empty response")
	}

	// Add assistant response to session.
	sess.AddAssistantMessage(lastContent)

	// Save session by appending messages.
	for _, msg := range sess.Messages[len(sess.Messages)-2:] {
		if err := v2.sessionStore.Append(ctx, sess.ID, msg); err != nil {
			v2.logger.Warn("failed to append to session", zap.Error(err))
		}
	}

	// Try to parse as analysis result.
	var result *model.AnalysisResult
	parsed, err := parseAnalysisResponse(lastContent)
	if err == nil {
		result = parsed
		result.AnalysisTime = time.Now()
	}

	v2.logger.Info("chat response complete",
		zap.String("session_id", sessionID),
		zap.Int("response_length", len(lastContent)),
	)

	return result, sessionID, nil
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
