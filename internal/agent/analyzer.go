package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/config"
	"github.com/sre/alert-analysis-agent/internal/model"
	"github.com/sre/alert-analysis-agent/internal/tools"
)

// Analyzer defines the interface for alert analysis operations.
type Analyzer interface {
	Analyze(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error)
}

// AlertAnalyzer implements the Analyzer interface using the Eino ADK framework.
// It orchestrates an LLM-powered agent with tool access to Prometheus, Kubernetes,
// and runbook data sources to produce structured alert analysis results.
type AlertAnalyzer struct {
	cfg    *config.Config
	logger *zap.Logger
	runner *adk.Runner
}

// analysisInstruction is the detailed SRE system prompt (in Chinese) that guides
// the agent's alert analysis behavior.
const analysisInstruction = `你是一个专业的SRE告警分析智能体。你的任务是深入分析收到的告警，评估其严重性，推断根因，并提供可操作的处置建议。

## 分析流程

### 1. 告警严重性评估
根据以下维度综合评估告警的严重程度：
- **持续时间**：告警已持续多久？短暂抖动还是长期劣化？
- **影响范围**：影响多少实例/Pod/节点？是单点故障还是大面积问题？
- **业务影响**：是否影响核心链路、用户可见服务或收入相关指标？
- **紧急程度**：是否需要立即人工介入，还是可以等待自动恢复？

### 2. 指标关联分析
使用 prometheus_query 工具获取相关指标数据，重点关注：
- CPU 使用率和负载（node_cpu_seconds_total, container_cpu_usage_seconds_total）
- 内存使用和压力（node_memory_MemAvailable_bytes, container_memory_working_set_bytes）
- 错误率（HTTP 5xx、gRPC errors、application error rate）
- 延迟分布（p50, p95, p99 latency）
- 饱和度指标（磁盘使用率、连接池使用率、队列深度）

构建 PromQL 查询时，结合告警中的 namespace、pod、node 等标签信息。

### 3. 基础设施状态检查
如果告警包含 namespace 或 pod 信息，使用 kubernetes_status 工具检查：
- Pod 状态（是否 CrashLoopBackOff、OOMKilled、Pending）
- 节点健康状态（NotReady、资源压力）
- 近期事件（调度失败、镜像拉取错误、探针失败）
- Deployment 状态（副本数是否满足预期）

### 4. 运维手册关联
使用 runbook_lookup 工具查找与当前告警匹配的运维手册：
- 如果找到匹配的 runbook，优先参考其中的诊断步骤和处置方案
- 如果未找到，基于你的SRE知识提供通用的排查思路

### 5. 输出格式
你的最终分析结果必须是严格的 JSON 格式，包含以下字段：

` + "```json" + `
{
  "severityAssessment": "对告警严重性的综合评估，包括影响范围、紧急程度和业务影响的详细描述",
  "rootCauseHypothesis": "基于收集到的指标和状态信息，推断的最可能的根因分析",
  "relatedMetrics": ["列出查询到的关键指标及其当前值，如 'CPU使用率: 95%', 'P99延迟: 2.3s'"],
  "suggestedActions": ["按优先级排列的具体处置建议，每条建议应包含具体操作步骤"],
  "confidenceScore": 0.85
}
` + "```" + `

其中 confidenceScore 为 0-1 之间的浮点数，表示你对根因推断的信心程度：
- 0.9-1.0: 高度确信，有明确证据支持
- 0.7-0.9: 较有把握，多数指标指向同一根因
- 0.5-0.7: 有一定推测成分，需要进一步确认
- 0.0-0.5: 信息不足，仅提供初步方向

请确保输出有效的 JSON，不要包含多余的解释文本。`

// NewAlertAnalyzer creates a new AlertAnalyzer instance with the given configuration.
// It initializes the LLM chat model, registers all analysis tools, and sets up
// the ADK agent and runner.
func NewAlertAnalyzer(cfg *config.Config, logger *zap.Logger) (Analyzer, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config must not be nil")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger must not be nil")
	}

	logger.Info("initializing alert analyzer",
		zap.String("model", cfg.LLM.Model),
		zap.String("base_url", cfg.LLM.BaseURL),
	)

	// Create the OpenAI-compatible chat model for the LLM backend.
	ctx := context.Background()
	chatModel, err := openai.NewChatModel(ctx, &openai.ChatModelConfig{
		APIKey:  cfg.LLM.APIKey,
		BaseURL: cfg.LLM.BaseURL,
		Model:   cfg.LLM.Model,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create chat model: %w", err)
	}

	// Initialize analysis tools.
	promTool, err := tools.NewPrometheusQueryTool()
	if err != nil {
		return nil, fmt.Errorf("failed to create prometheus query tool: %w", err)
	}

	k8sTool, err := tools.NewKubernetesQueryTool()
	if err != nil {
		return nil, fmt.Errorf("failed to create kubernetes query tool: %w", err)
	}

	runbookTool, err := tools.NewRunbookLookupTool()
	if err != nil {
		return nil, fmt.Errorf("failed to create runbook lookup tool: %w", err)
	}

	allTools := []tool.BaseTool{promTool, k8sTool, runbookTool}
	logger.Info("registered analysis tools",
		zap.Int("tool_count", len(allTools)),
	)

	// Build the ADK agent with system instruction and tool access.
	agent, err := adk.NewChatModelAgent(ctx, &adk.ChatModelAgentConfig{
		Name:        "alert_analyzer",
		Description: "SRE alert analysis agent",
		Instruction: analysisInstruction,
		Model:       chatModel,
		ToolsConfig: adk.ToolsConfig{
			ToolsNodeConfig: compose.ToolsNodeConfig{
				Tools: allTools,
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create chat model agent: %w", err)
	}

	// Create the runner that drives the agent execution loop.
	runner := adk.NewRunner(ctx, adk.RunnerConfig{Agent: agent})

	return &AlertAnalyzer{
		cfg:    cfg,
		logger: logger,
		runner: runner,
	}, nil
}

// Analyze processes a single alert through the LLM agent and returns a structured
// analysis result. It applies a context timeout to prevent unbounded execution.
func (a *AlertAnalyzer) Analyze(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error) {
	a.logger.Info("starting alert analysis",
		zap.String("alert_name", alert.AlertName),
		zap.String("severity", alert.Severity),
		zap.Duration("duration", alert.Duration()),
		zap.String("namespace", alert.Namespace),
		zap.String("pod", alert.Pod),
	)

	// Apply a timeout to prevent runaway agent loops.
	analysisTimeout := 120 * time.Second
	if a.cfg.Server.Timeout > 0 {
		analysisTimeout = a.cfg.Server.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, analysisTimeout)
	defer cancel()

	// Build the user prompt from alert metadata.
	prompt := buildAlertPrompt(&alert)

	a.logger.Debug("sending prompt to agent",
		zap.Int("prompt_length", len(prompt)),
	)

	// Run the agent with the alert prompt.
	events := a.runner.Run(ctx, []adk.Message{schema.UserMessage(prompt)})

	// Collect the final message content from the event stream.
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
		a.logger.Warn("agent returned empty response",
			zap.String("alert_name", alert.AlertName),
		)
		return nil, fmt.Errorf("agent returned empty response for alert %s", alert.AlertName)
	}

	a.logger.Debug("received agent response",
		zap.Int("response_length", len(lastContent)),
	)

	// Parse the JSON response into a structured analysis result.
	result, err := parseAnalysisResponse(lastContent)
	if err != nil {
		a.logger.Warn("failed to parse JSON response, falling back to raw text",
			zap.Error(err),
			zap.String("raw_output", truncate(lastContent, 500)),
		)
		// Fallback: wrap raw text in a minimal result.
		result = &model.AnalysisResult{
			SeverityAssessment:  "分析完成（非结构化输出）",
			RootCauseHypothesis: "无法从LLM输出中解析结构化JSON，以下为原始分析内容",
			RelatedMetrics:      []string{},
			SuggestedActions:    []string{lastContent},
			ConfidenceScore:     0.3,
		}
	}

	// Populate metadata fields.
	result.Alert = &alert
	result.AnalysisTime = time.Now()
	result.RawLLMOutput = lastContent

	a.logger.Info("alert analysis complete",
		zap.String("alert_name", alert.AlertName),
		zap.Float64("confidence_score", result.ConfidenceScore),
		zap.Int("suggested_actions", len(result.SuggestedActions)),
	)

	return result, nil
}

// buildAlertPrompt constructs a detailed user message from the alert metadata
// to send to the analysis agent.
func buildAlertPrompt(alert *model.Alert) string {
	var sb strings.Builder

	sb.WriteString("请分析以下告警并提供详细的根因分析和处置建议：\n\n")
	sb.WriteString(fmt.Sprintf("## 告警基本信息\n"))
	sb.WriteString(fmt.Sprintf("- 告警名称: %s\n", alert.AlertName))
	sb.WriteString(fmt.Sprintf("- 严重程度: %s\n", alert.Severity))
	sb.WriteString(fmt.Sprintf("- 状态: %s\n", alert.Status))
	sb.WriteString(fmt.Sprintf("- 持续时间: %s\n", alert.Duration().Round(time.Second)))
	sb.WriteString(fmt.Sprintf("- 开始时间: %s\n", alert.StartsAt.Format(time.RFC3339)))

	if !alert.EndsAt.IsZero() {
		sb.WriteString(fmt.Sprintf("- 结束时间: %s\n", alert.EndsAt.Format(time.RFC3339)))
	}

	sb.WriteString(fmt.Sprintf("- 指纹: %s\n", alert.Fingerprint))

	if alert.GeneratorURL != "" {
		sb.WriteString(fmt.Sprintf("- 生成链接: %s\n", alert.GeneratorURL))
	}

	// Add Kubernetes context if available.
	if alert.Namespace != "" || alert.Pod != "" || alert.Node != "" {
		sb.WriteString("\n## 基础设施上下文\n")
		if alert.Namespace != "" {
			sb.WriteString(fmt.Sprintf("- Namespace: %s\n", alert.Namespace))
		}
		if alert.Pod != "" {
			sb.WriteString(fmt.Sprintf("- Pod: %s\n", alert.Pod))
		}
		if alert.Node != "" {
			sb.WriteString(fmt.Sprintf("- Node: %s\n", alert.Node))
		}
	}

	if alert.RunbookURL != "" {
		sb.WriteString(fmt.Sprintf("\n## 关联运维手册\n"))
		sb.WriteString(fmt.Sprintf("- Runbook URL: %s\n", alert.RunbookURL))
	}

	// Add all labels.
	if len(alert.Labels) > 0 {
		sb.WriteString("\n## 标签 (Labels)\n")
		for k, v := range alert.Labels {
			sb.WriteString(fmt.Sprintf("- %s: %s\n", k, v))
		}
	}

	// Add all annotations.
	if len(alert.Annotations) > 0 {
		sb.WriteString("\n## 注解 (Annotations)\n")
		for k, v := range alert.Annotations {
			sb.WriteString(fmt.Sprintf("- %s: %s\n", k, v))
		}
	}

	sb.WriteString("\n请使用可用工具收集相关指标和状态信息，然后输出JSON格式的分析结果。")

	return sb.String()
}

// parseAnalysisResponse attempts to extract and parse a JSON analysis result
// from the LLM's response text. It handles responses that may contain
// markdown code fences or extra text around the JSON block.
func parseAnalysisResponse(response string) (*model.AnalysisResult, error) {
	// Extract JSON from potential markdown code blocks.
	jsonStr := extractJSON(response)

	var result model.AnalysisResult
	if err := json.Unmarshal([]byte(jsonStr), &result); err != nil {
		return nil, fmt.Errorf("failed to parse analysis JSON: %w", err)
	}

	// Validate confidence score is within bounds.
	if result.ConfidenceScore < 0 {
		result.ConfidenceScore = 0
	}
	if result.ConfidenceScore > 1 {
		result.ConfidenceScore = 1
	}

	return &result, nil
}

// extractJSON finds the JSON object within a response that may be wrapped
// in markdown code fences or have surrounding text.
func extractJSON(response string) string {
	// Try to find JSON within ```json ... ``` code blocks.
	if idx := strings.Index(response, "```json"); idx != -1 {
		rest := response[idx+7:] // skip past ```json
		if endIdx := strings.Index(rest, "```"); endIdx != -1 {
			return strings.TrimSpace(rest[:endIdx])
		}
	}

	// Try generic ``` blocks.
	if idx := strings.Index(response, "```"); idx != -1 {
		rest := response[idx+3:]
		if endIdx := strings.Index(rest, "```"); endIdx != -1 {
			candidate := strings.TrimSpace(rest[:endIdx])
			// Only use if it looks like JSON.
			if strings.HasPrefix(candidate, "{") {
				return candidate
			}
		}
	}

	// Try to find the outermost { ... } in the response.
	startIdx := strings.Index(response, "{")
	endIdx := strings.LastIndex(response, "}")
	if startIdx != -1 && endIdx > startIdx {
		return response[startIdx : endIdx+1]
	}

	// Return the raw response as-is and let the parser fail.
	return response
}

// truncate shortens a string to the given maximum length, appending "..." if truncated.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
