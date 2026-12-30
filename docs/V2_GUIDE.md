# Alert Analysis Agent V2 使用与 API 契约指南

> 基于 CloudWeGo Eino ADK 的告警分析智能体 V2 文档。本文所有配置字段、HTTP 路由、JSON 响应结构、并发模型与监控指标均严格对齐当前代码实现。

## V2 核心模块

1. **中英文 RAG 检索 (`internal/rag`)**
   - 扫描本地 JSON 历史告警与 Markdown 故障案例/运维手册目录（默认 `./historical-alerts`、`./incident-cases`、`./runbooks`）。
   - 采用 Unicode/CJK 感知分词 + BM25 评分与元数据加权，支持中文查询（例如 `"内存泄漏 频繁触发 GC"`）与英文术语混合召回。
   - 片段预览采用 UTF-8 rune 安全截断，内置 TTL 索引缓存（默认 `5m`）。
2. **告警风暴聚合 (`internal/aggregator`)**
   - 跨请求滑动窗口指纹去重 + 分层拓扑聚合（`same_pod`、`same_node`、`same_namespace`、`cascade`）。
   - 当同组告警数达到 `aggregator.min_alerts_for_escalation`（默认 `3`）时自动将分组严重度升级为 `critical`。
   - 批量分析时将完整 `AlertGroup` 风暴摘要（模式、告警总数、时间跨度、受影响对象与样本明细）注入 Prompt，由 `errgroup` 有界并发池（`analysis.max_concurrency`，默认 `5`）并发执行。
3. **多轮对话会话 (`internal/session`)**
   - 支持 `memory`（内存 + 定时清理 goroutine，停机优雅 `Close()`）与 `file`（原子写 + `index.json` 索引 + 严格 `session_id` 白名单防路径穿越）两种存储。
   - 发送至 LLM 前对长会话历史执行滑动窗口裁剪，保留初始上下文与近期对话，避免触顶模型 Context Window。
4. **多平台通知 (`internal/notifier`)**
   - 支持飞书交互卡片 (`feishu`)、Slack Block Kit (`slack`)、钉钉 Markdown (`dingtalk`) 并行分发。
   - 支持飞书/钉钉自定义机器人 HMAC-SHA256 加签（`secret`）、解析 HTTP 200 响应体中的业务错误码（飞书 `code` / 钉钉 `errcode`）、Outbound SSRF 私有网段校验、最低严重性过滤（`min_severity`）与按指纹去重冷却（`dedup_cooldown`）。
5. **Kubernetes 只读诊断工具 (`internal/tools/kubernetes.go`)**
   - 基于真实 `k8s.io/client-go` 实现严格只读（`get`/`list`）的 `pod`、`node`、`event`、`deployment` 状态查询，支持集群内（`in_cluster: true`）与集群外（`kubeconfig` / `KUBECONFIG`）两种认证方式。
   - **安全与脱敏边界**：采用严格字段白名单，绝不返回容器 `Env`、`EnvFrom`、`Command`、`Args`、`VolumeMounts` 或 `kubectl.kubernetes.io/last-applied-configuration` 注解；通过 `max_items`（默认 `20`）与 64 KiB UTF-8 安全输出截断防止大集群撑爆 LLM 上下文。
   - **最小权限 RBAC**：仓库提供 [deploy/k8s/rbac-readonly.yaml](../deploy/k8s/rbac-readonly.yaml)，仅授予 core API 组 `pods`/`nodes`/`events` 与 `apps` 组 `deployments` 的 `get`/`list` 权限（不含 `secrets`/`configmaps`/`pods/log`/`pods/exec`/`watch` 及任何写操作）。
   - **安全默认与快速失败**：默认 `kubernetes.enabled: false`、`kubernetes.allow_mock: false`；开启 `enabled: true` 后若客户端初始化或 API 调用失败将直接报错，绝不静默回退 Mock。

## 配置与启动

### 1. YAML 严格配置（单一事实来源）

完整配置模板见根目录 [config.example.yaml](../config.example.yaml)。加载器使用 `viper.UnmarshalExact`（任何未知键名都会立即报错退出）并执行 `Config.Validate()` 强校验：

```yaml
llm:
  api_key: "sk-your-api-key-here"
  base_url: "https://api.openai.com/v1"
  model: "gpt-4"
  temperature: 0.3
  timeout: "60s"

prometheus:
  address: "http://localhost:9090"
  timeout: "30s"

kubernetes:
  enabled: false # 设为 true 启用真实只读 client-go（失败直接报错，绝不静默回退 Mock）
  kubeconfig: "" # 集群外 kubeconfig 路径（不可与 in_cluster 同时设置）
  in_cluster: false # 集群内 ServiceAccount 模式（配合 deploy/k8s/rbac-readonly.yaml）
  namespace: "default"
  timeout: "10s"
  max_items: 20
  allow_mock: false # 仅限本地开发演示，不可与 enabled: true 同时开启；生产务必保持 false

server:
  addr: ":8080"
  webhook_path: "/webhook/alertmanager"
  timeout: "60s"
  auth:
    enabled: true
    api_key: "replace-with-your-api-key"
  webhook_auth:
    enabled: true
    shared_secret: "replace-with-your-webhook-secret"

analysis:
  max_tokens: 4096
  max_concurrency: 5 # AnalyzeBatch 的 errgroup 并发上限
  system_prompt: ""

runbook:
  dir: "./runbooks"

rag:
  enabled: true
  directories:
    - "./historical-alerts"
    - "./incident-cases"
    - "./runbooks"
  cache_ttl: "5m"

session:
  enabled: true
  store: "file" # "memory" 或 "file"
  directory: "./sessions"
  ttl: "30m"
  max_sessions: 100

aggregator:
  enabled: true
  window_duration: "5m"
  min_alerts_for_escalation: 3

notification:
  enabled: true
  min_severity: "warning" # "", "info", "warning", "critical"
  dedup_cooldown: "5m"
  platforms:
    - type: "feishu"
      webhook_url: "YOUR_FEISHU_WEBHOOK_URL"
      secret: ""
      enabled: true
      timeout: "10s"
```

所有配置项均可通过 `ALERT_AGENT_` 前缀环境变量覆盖（点号替换为下划线），例如：

```bash
export ALERT_AGENT_LLM_API_KEY="sk-..."
export ALERT_AGENT_SERVER_AUTH_API_KEY="my-api-key"
export ALERT_AGENT_SERVER_WEBHOOK_AUTH_SHARED_SECRET="my-webhook-secret"
```

### 2. 启动与 CLI 覆盖行为

`cmd/alert-agent/main.go` 的 V2 启动规则如下：
- **自动启用**：当 YAML 中 `rag.enabled`、`session.enabled`、`aggregator.enabled`、`notification.enabled` 任意一项为 `true`，或命令行传入 `--v2` / 任意 V2 flag 时，自动进入 V2 模式。
- **配置合并**：先通过 `agent.ToV2Config(cfg)` 加载完整 YAML V2 配置作为基线，仅对用户显式传入的 flags（`cmd.Flags().Changed(...)`）执行局部覆盖。
- **`--v2` 语义**：在保留 YAML 中目录、存储类型、窗口与通知器设置的前提下，若未显式关闭，则开启 `EnableSession` 与 `EnableAggregator`。

```bash
make build

# 直接按 config.yaml 启动（YAML 中任一 V2 开关为 true 即自动启用 V2）
./bin/alert-agent serve -c config.yaml

# 显式传入 CLI flag 局部覆盖 YAML 配置
./bin/alert-agent serve -c config.yaml \
  --v2 \
  --rag-dirs "./historical-alerts,./incident-cases" \
  --enable-session \
  --enable-aggregator \
  --aggregator-window 10m \
  --notifier "feishu:YOUR_FEISHU_WEBHOOK_URL,slack:YOUR_SLACK_WEBHOOK_URL"
```

## HTTP API 契约

> 以下示例通过环境变量 `API_KEY`（对应 `server.auth.api_key`）与 `WEBHOOK_SECRET`（对应 `server.webhook_auth.shared_secret`）传递凭据，避免将密钥明文写入命令历史。所有错误响应均脱敏并附带 `request_id`，不会泄露内部错误堆栈。

### 1. Alertmanager Webhook (`POST /webhook/alertmanager`)

V2 模式下自动路由至 `AnalyzeBatch`（聚合 + RAG + 通知）；支持 `Authorization: Bearer <shared_secret>` 或 `X-Signature-256: sha256=<hex>` 验签。

```bash
curl -X POST http://localhost:8080/webhook/alertmanager \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${WEBHOOK_SECRET}" \
  -d @examples/sample-alertmanager-webhook.json
```

**响应结构（V2 模式）：**

```json
{
  "results": [
    {
      "alert": { "alertname": "HighMemoryUsage", "severity": "warning", "...": "..." },
      "severityAssessment": "warning - 内存使用率超过 80% 阈值",
      "rootCauseHypothesis": "可能存在缓存或连接未释放导致的内存持续增长",
      "relatedMetrics": ["container_memory_working_set_bytes"],
      "suggestedActions": ["采集堆内存 Profile 检查对象分配"],
      "confidenceScore": 0.85,
      "analysisTime": "2026-01-15T10:45:00Z",
      "rawLLMOutput": "{...}"
    }
  ],
  "groups": [
    {
      "group_id": "grp_...",
      "pattern": "none",
      "severity": "warning",
      "count": 1,
      "start_time": "2024-03-15T09:45:00Z",
      "end_time": "2024-03-15T09:45:00Z"
    }
  ],
  "errors": null,
  "total": 1,
  "analyzed": 1,
  "request_id": "9f2a..."
}
```

### 2. RAG 增强单条分析 (`POST /api/analyze/v2`)

接收单个 `model.Alert` JSON（例如 `examples/sample-alert.json`），返回 `model.AnalysisResult`；历史案例由 Agent 调用 `search_historical_cases` 工具后融入根因与处置建议（响应体按 `model.AnalysisResult` 结构输出，不包含额外的 `historicalCases` 顶层字段）。

```bash
curl -X POST http://localhost:8080/api/analyze/v2 \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${API_KEY}" \
  -d @examples/sample-alert.json
```

**响应示例 (`model.AnalysisResult`)：**

```json
{
  "alert": {
    "alertname": "HighMemoryUsage",
    "severity": "warning",
    "status": "firing",
    "namespace": "production",
    "pod": "user-service-3a7f2b-k8m1q",
    "node": "worker-node-02"
  },
  "severityAssessment": "中危告警：内存使用率达到 80%，存在 OOMKill 风险",
  "rootCauseHypothesis": "结合历史案例 CASE-2024-001，可能由未关闭连接或无界缓存导致内存泄漏",
  "relatedMetrics": [
    "container_memory_working_set_bytes",
    "go_gc_duration_seconds"
  ],
  "suggestedActions": [
    "1. 检查最近一次发布变更与连接池配置",
    "2. 通过 pprof 采集堆内存快照定位泄漏对象",
    "3. 必要时先滚动重启受影响 Pod 缓解风险"
  ],
  "confidenceScore": 0.88,
  "analysisTime": "2026-01-15T10:45:00Z",
  "rawLLMOutput": "{...}"
}
```

### 3. 批量分析 + 告警聚合 (`POST /api/analyze/batch`)

**请求体必须为顶层 JSON 数组 `[]model.Alert`**（非 `{"alerts":[...]}` 包装对象），可直接传入 `examples/sample-batch.json`：

```bash
curl -X POST http://localhost:8080/api/analyze/batch \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${API_KEY}" \
  -d @examples/sample-batch.json
```

**响应示例：**

```json
{
  "results": [
    {
      "alert": { "alertname": "HighCPUUsage", "...": "..." },
      "severityAssessment": "...",
      "rootCauseHypothesis": "...",
      "relatedMetrics": [],
      "suggestedActions": [],
      "confidenceScore": 0.86,
      "analysisTime": "2026-01-15T10:45:00Z",
      "rawLLMOutput": "{...}"
    }
  ],
  "groups": [
    {
      "group_id": "grp_...",
      "pattern": "same_pod",
      "severity": "critical",
      "count": 3,
      "start_time": "2024-03-20T10:00:00Z",
      "end_time": "2024-03-20T10:15:00Z"
    }
  ],
  "total": 5,
  "analyzed": 3,
  "request_id": "7c1d..."
}
```

> 若部分告警组分析失败，响应仍返回 HTTP 200 并附加 `"errors": ["one or more alert group analyses failed"]`；若全部失败则返回 HTTP 500。

### 4. 多轮对话与会话查询 (`POST /api/chat`, `POST /api/chat/:session_id`, `GET /api/sessions/:alert_id`)

```bash
# 第一轮：创建新会话（可选传 alert_id 以便按告警归档查询）
curl -X POST http://localhost:8080/api/chat \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${API_KEY}" \
  -d '{
    "alert_id": "alert-highcpu-001",
    "message": "分析 production 命名空间 api-server Pod 的 HighCPUUsage 告警"
  }'
```

**响应示例 (`ChatResponse` + `request_id`)：**

```json
{
  "session_id": "a1b2c3d4e5f6...",
  "reply": "初步判断为高频 GC 引发 CPU 飙升，建议检查堆内存增长趋势。",
  "request_id": "4e8b..."
}
```

> 当 LLM 回复恰好包含可解析的结构化分析 JSON 时，响应还会额外包含 `"analysis": { ... }` 字段；自然语言追问则始终完整保留在 `"reply"` 中。

```bash
# 第二轮：携带 session_id 追问
curl -X POST http://localhost:8080/api/chat/a1b2c3d4e5f6... \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${API_KEY}" \
  -d '{
    "message": "具体应该采集哪些 pprof 指标来确认是否存在内存泄漏？"
  }'

# 按 alert_id 查询关联的全部会话
curl -X GET http://localhost:8080/api/sessions/alert-highcpu-001 \
  -H "Authorization: Bearer ${API_KEY}"
```

**`GET /api/sessions/:alert_id` 响应示例：**

```json
{
  "sessions": [
    {
      "id": "a1b2c3d4e5f6...",
      "alert_id": "alert-highcpu-001",
      "messages": [ ... ],
      "created_at": "2026-01-15T10:40:00Z",
      "updated_at": "2026-01-15T10:42:00Z"
    }
  ],
  "count": 1,
  "alert_id": "alert-highcpu-001",
  "request_id": "9a0c..."
}
```

### 5. CLI 多轮对话与单条分析

```bash
# 单条文件分析（make analyze 的底层命令）
./bin/alert-agent analyze -c config.yaml --file examples/sample-alert.json

# CLI 创建多轮对话（session_id 会输出到 stderr，回复输出到 stdout）
./bin/alert-agent chat -c config.yaml \
  --alert-id alert-highcpu-001 \
  --message "分析 HighCPUUsage 告警"

# 继续已有会话（需配置 session.store: file 才能跨 CLI 进程持久化）
./bin/alert-agent chat -c config.yaml \
  -s <session_id> \
  --message "请给出分步排查命令"
```

## 并发控制与 Prometheus 监控指标

### 批量分析并发池
- `AlertAnalyzerV2.AnalyzeBatch` 使用 `golang.org/x/sync/errgroup` 配合 `eg.SetLimit(limit)` 控制并发上限。
- 并发度通过 `analysis.max_concurrency` 配置，默认值为 **`5`**（当未配置或 `<= 0` 时回退到默认值 `5`）。
- 单个告警组分析失败不会取消同批次其他健康告警组的执行，最终聚合返回部分结果与错误摘要。

### `/metrics` 导出指标清单

`GET /metrics` 使用独立 `prometheus.Registry` 配合 `promhttp.HandlerFor(..., EnableOpenMetrics: true)` 暴露真实指标（除标准 `go_*` / `process_*` 采集器外，业务指标均以 `alert_agent_` 为命名空间前缀）：

| 指标名 | 类型 | 标签 | 说明 |
| :--- | :--- | :--- | :--- |
| `alert_agent_http_requests_total` | Counter | `method`, `path`, `status` | HTTP 请求总数 |
| `alert_agent_http_request_duration_seconds` | Histogram | `method`, `path` | HTTP 请求耗时（秒） |
| `alert_agent_analysis_total` | Counter | `mode`, `status` | 分析执行总数（`mode`: `v1`/`v2_rag`/`batch`/`chat`；`status`: `success`/`error`） |
| `alert_agent_analysis_duration_seconds` | Histogram | `mode` | 分析执行延迟（秒） |
| `alert_agent_analysis_errors_total` | Counter | `mode` | 分析失败总数 |
| `alert_agent_aggregator_input_alerts_total` | Counter | — | 聚合器累计接收告警总数 |
| `alert_agent_aggregator_groups_total` | Counter | — | 聚合器累计输出分组总数 |
| `alert_agent_aggregator_reduction_ratio` | Gauge | — | 最近一次聚合的压缩比（`groups / input_alerts`） |
| `alert_agent_rag_retrievals_total` | Counter | `status` | RAG 检索次数（`hit`/`miss`/`error`） |
| `alert_agent_rag_errors_total` | Counter | — | RAG 检索错误总数 |
| `alert_agent_notifications_total` | Counter | `platform`, `status` | 通知投递次数（`platform`: `feishu`/`slack`/`dingtalk`；`status`: `sent`/`failed`/`suppressed`） |

**常用 PromQL 查询示例：**

```promql
# V2 RAG 分析 P95 延迟
histogram_quantile(0.95, sum(rate(alert_agent_analysis_duration_seconds_bucket{mode="v2_rag"}[5m])) by (le))

# RAG 检索命中率
sum(rate(alert_agent_rag_retrievals_total{status="hit"}[5m]))
/
clamp_min(sum(rate(alert_agent_rag_retrievals_total[5m])), 1)

# 告警聚合最新压缩比
alert_agent_aggregator_reduction_ratio

# 各平台通知发送成功率
sum by (platform) (rate(alert_agent_notifications_total{status="sent"}[5m]))
/
clamp_min(sum by (platform) (rate(alert_agent_notifications_total{status=~"sent|failed"}[5m])), 1)
```

## 故障排查

- **启动报 `unmarshalling config` 未知字段错误**：配置加载已启用 `UnmarshalExact`，请对照 [config.example.yaml](../config.example.yaml) 检查是否存在拼写错误或旧版键名（例如已废弃的 `llm.api_base_url`、`runbooks.directory`、`notifications`）。
- **请求 `/api/*` 返回 `401 Unauthorized`**：`server.auth.enabled` 默认为 `true`，请检查是否传入 `Authorization: Bearer <api_key>` 或 `X-API-Key: <api_key>`。
- **`GET /api/sessions/:alert_id` 返回 `503 Service Unavailable`**：确认已在 `config.yaml` 中启用 `session.enabled: true`（或启动时传入 `--enable-session` / `--v2`）。
- **LLM 提示 `kubernetes_status` 不可用**：默认配置下 `kubernetes.enabled` 与 `kubernetes.allow_mock` 均为 `false`。如需启用真实只读集群诊断，请设置 `kubernetes.enabled: true` 并配置 `kubeconfig` 或 `in_cluster: true`（配合 `deploy/k8s/rbac-readonly.yaml`）；生产环境切勿开启 `allow_mock: true`。
- **飞书/钉钉 HTTP 200 但日志报发送失败**：通知器会解析响应体中的 `code`（飞书）与 `errcode`（钉钉），请检查机器人关键词策略、加签 `secret` 配置或目标域名是否命中内网 SSRF 防护策略。
