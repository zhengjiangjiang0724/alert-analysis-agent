# Alert Analysis Agent

[![CI](https://github.com/zhengjiangjiang0724/alert-analysis-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/zhengjiangjiang0724/alert-analysis-agent/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

基于 [CloudWeGo Eino ADK](https://github.com/cloudwego/eino) 的 SRE 告警分析智能体，支持告警风暴滑动窗口聚合、中英文 RAG 历史案例检索、多轮对话会话管理、多平台通知集成与 Prometheus 可观测性指标暴露。

> **项目定位**：个人脱敏开源原型版本，用于验证基于 CloudWeGo Eino 的告警风暴滑动窗口聚合、RAG 历史故障案例检索与只读智能排障架构（企业级实践可按需扩展为确定性 DAG 并行采集 + 独立只读 MCP Server 隔离层）。

## 功能特性

### V1 核心能力
- **Eino ADK ReAct Agent**：基于 OpenAI 兼容模型与工具调用循环进行告警分析，严格传播事件错误与模型重试配置
- **Prometheus 指标查询 (`prometheus_query`)**：复用连接池与响应体大小上限，支持 Bearer Token / Basic Auth / 自定义请求头
- **Runbook 关联 (`runbook_lookup`)**：从本地 Markdown 运维手册目录检索处置步骤
- **Kubernetes 只读诊断工具 (`kubernetes_status`)**：基于真实 `k8s.io/client-go` 提供严格只读（`get`/`list`）的 `pod`、`node`、`event`、`deployment` 状态诊断；采用字段白名单脱敏（严禁输出 `Env`/`EnvFrom`/`Command`/`Args`/`last-applied-configuration` 等敏感字段），内置 `max_items` 上限与 64 KiB UTF-8 安全输出截断，并提供最小权限只读 RBAC 清单 [deploy/k8s/rbac-readonly.yaml](deploy/k8s/rbac-readonly.yaml)。默认关闭（`kubernetes.enabled: false`、`kubernetes.allow_mock: false`），启用真实客户端后初始化失败直接报错，绝不静默回退 Mock
- **安全基线**：`/api/*` 默认启用 fail-closed 鉴权（`Authorization: Bearer` / `X-API-Key`），`/webhook/alertmanager` 支持 HMAC-SHA256 验签与 Bearer 共享密钥校验，告警文本使用 `<untrusted_alert_data>` 边界隔离

### V2 增强能力
- **中英文 RAG 检索 (`search_historical_cases`)**：支持 Unicode/CJK 分词与 BM25 相似度评分、UTF-8 安全截断及 TTL 缓存
- **告警风暴识别与聚合 (`SlidingWindowAggregator`)**：指纹去重、分层拓扑聚合（`same_pod` / `same_node` / `same_namespace` / `cascade`）、自动严重度升级，配合 `errgroup` 有界并发池（`analysis.max_concurrency`，默认 `5`）批量分析
- **多轮对话 (`Session`)**：支持 `memory` / `file` 两种后端、严格 `session_id` 白名单校验、滑动窗口历史裁剪
- **多平台通知 (`Notifier`)**：支持飞书交互卡片、Slack Block Kit、钉钉 Markdown，内置飞书/钉钉 HMAC-SHA256 加签、HTTP 200 业务错误码解析、Outbound SSRF 防护、严重度门槛过滤与去重冷却
- **可观测性 (`/metrics`)**：基于 `prometheus/client_golang` 暴露标准 Prometheus / OpenMetrics 抓取指标

## 架构设计

```mermaid
flowchart LR
    AM["Alertmanager / API Client"] --> HTTP["Gin HTTP Server\n(Auth / HMAC / Metrics)"]
    HTTP --> AGG["SlidingWindowAggregator\n(Dedup & Storm Grouping)"]
    AGG --> POOL["errgroup Bounded Pool\n(analysis.max_concurrency)"]
    POOL --> AGENT["Eino ADK ReAct Agent"]
    AGENT --> PROM["prometheus_query"]
    AGENT --> RB["runbook_lookup"]
    AGENT --> RAG["search_historical_cases\n(CJK + BM25 RAG)"]
    AGENT --> K8S["kubernetes_status\n(Read-Only client-go)"]
    AGENT <--> SESS["Session Store\n(memory / file)"]
    POOL --> NOTIFY["Policy + MultiNotifier\n(Feishu / Slack / DingTalk)"]
    HTTP --> METRICS["GET /metrics\n(Prometheus Registry)"]
```

## 快速开始

### 1. 准备配置

`config.example.yaml` 与 `internal/config/config.go` 中的严格 Schema 保持一致。加载器使用独立 `viper.New()` 实例配合 `UnmarshalExact`（**拒绝任何未知字段**）和 `Validate()` 启动期校验，并支持 `ALERT_AGENT_` 前缀环境变量覆盖（例如 `ALERT_AGENT_LLM_API_KEY`、`ALERT_AGENT_SERVER_AUTH_API_KEY`、`ALERT_AGENT_SERVER_WEBHOOK_AUTH_SHARED_SECRET`）。

```bash
cp config.example.yaml config.yaml
# 编辑 config.yaml，至少填入真实 llm.api_key，并按需修改 server.auth.api_key 与 server.webhook_auth.shared_secret
```

### 2. 构建与查看版本

```bash
make build
./bin/alert-agent version
```

### 3. 启动服务

当 `config.yaml` 中任一 V2 区块（`rag.enabled`、`session.enabled`、`aggregator.enabled`、`notification.enabled`）为 `true`，或传入 `--v2` / 任意 V2 CLI flags 时，服务自动进入 V2 模式。V2 配置以 `agent.ToV2Config(cfg)` 为基线，**仅显式传入的 CLI flags 会覆盖对应字段**，不会清空 YAML 中已配置的其他 V2 选项。

```bash
# 使用 config.yaml 启动（若 YAML 中启用了任意 V2 特性将自动开启 V2）
./bin/alert-agent serve -c config.yaml

# 显式启用 V2 并按需用 CLI flags 覆盖部分配置
./bin/alert-agent serve -c config.yaml --v2 \
  --rag-dirs "./historical-alerts,./incident-cases,./runbooks" \
  --aggregator-window 5m
```

### 4. 发送示例 Alertmanager Webhook

> 注意：`POST /webhook/alertmanager` 接收标准 Alertmanager Webhook 载荷（包含顶层 `alerts` 数组），请使用 `examples/sample-alertmanager-webhook.json`。若沿用 `config.example.yaml` 中 `server.webhook_auth.enabled: true`，需携带 `Authorization: Bearer <shared_secret>` 或 `X-Signature-256: sha256=<hex>`。

```bash
export WEBHOOK_SECRET="your-webhook-secret"

curl -X POST http://localhost:8080/webhook/alertmanager \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${WEBHOOK_SECRET}" \
  -d @examples/sample-alertmanager-webhook.json
```

### 5. CLI 单条分析

`make analyze` 会自动构建二进制并调用 `--file examples/sample-alert.json`：

```bash
make analyze
# 等价于：
./bin/alert-agent analyze --file examples/sample-alert.json
```

## HTTP API 一览

所有 `/api/*` 接口默认启用鉴权（`server.auth.enabled: true`），请求需附带 `Authorization: Bearer <api_key>` 或 `X-API-Key: <api_key>`。

| 方法与路径 | 模式 | 鉴权 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET /health` | V1 / V2 | 免鉴权 | 存活探针，返回 `{"status":"ok","timestamp":"..."}` |
| `GET /metrics` | V1 / V2 | 免鉴权 | Prometheus / OpenMetrics 监控指标（生产建议在网关层限制访问） |
| `POST /webhook/alertmanager` | V1 / V2 | `webhook_auth` | 接收 `AlertmanagerPayload`；V2 自动走聚合 + RAG + 通知管线 |
| `POST /api/analyze` | V1 / V2 | `auth` | 单条 `model.Alert` 分析，返回 `model.AnalysisResult` |
| `POST /api/analyze/v2` | V2 | `auth` | 单条 `model.Alert` 的 RAG 增强分析，返回 `model.AnalysisResult` |
| `POST /api/analyze/batch` | V2 | `auth` | 接收顶层 JSON 数组 `[]model.Alert`（如 `examples/sample-batch.json`），返回 `results` 与 `groups` |
| `POST /api/chat` | V2 | `auth` | 创建新多轮对话会话，返回 `session_id`、`reply` 与可选 `analysis` |
| `POST /api/chat/:session_id` | V2 | `auth` | 在已有会话中继续追问 |
| `GET /api/sessions/:alert_id` | V2 | `auth` | 查询指定 `alert_id` 关联的全部会话列表 |

详细请求/响应 JSON 契约、Prometheus 指标清单及 V2 调优说明请参阅 [V2 完整使用指南](docs/V2_GUIDE.md)。

## 项目结构

```text
alert-analysis-agent/
├── cmd/alert-agent/          # CLI 入口（serve / analyze / chat / version）
├── internal/
│   ├── agent/                # Eino ADK Agent（V1 + V2、ToV2Config、errgroup 并发池）
│   ├── aggregator/           # 滑动窗口告警聚合与风暴模式检测
│   ├── config/               # 严格 Schema 配置加载（UnmarshalExact + Validate）
│   ├── metrics/              # Prometheus 指标定义与 Registry
│   ├── model/                # Alert / AlertmanagerPayload / AnalysisResult / ChatResponse
│   ├── notifier/             # 飞书 / Slack / 钉钉通知器、加签、SSRF 防护与策略封装
│   ├── rag/                  # CJK/Unicode 分词 + BM25 本地文件检索与 RAG Tool
│   ├── server/               # Gin HTTP Server、鉴权/验签中间件与 V1/V2 路由
│   ├── session/              # MemoryStore / FileStore 会话存储与上下文裁剪
│   └── tools/                # Prometheus / Runbook / Kubernetes 只读 client-go 诊断工具
├── deploy/k8s/               # 最小权限只读 Kubernetes RBAC 清单（rbac-readonly.yaml）
├── historical-alerts/        # 历史告警样例（RAG 默认目录）
├── incident-cases/           # 故障案例样例（RAG 默认目录）
├── runbooks/                 # Markdown 运维手册
├── examples/                 # 示例载荷（Webhook / 单条 / 批量）
├── docs/V2_GUIDE.md          # V2 API 契约与运维指南
├── .github/workflows/ci.yml  # GitHub Actions CI（test / lint / security / docker）
├── Dockerfile                # 多阶段、多架构（TARGETOS/TARGETARCH）非 root 容器镜像
└── Makefile                  # 构建、测试、格式化、样例分析与容器构建目标
```

## 核心依赖

| 依赖 | 用途 |
| :--- | :--- |
| [CloudWeGo Eino](https://github.com/cloudwego/eino) | LLM ADK Agent 与工具调用编排 |
| [Gin](https://github.com/gin-gonic/gin) | HTTP Server 与中间件 |
| [Prometheus client_golang](https://github.com/prometheus/client_golang) | `/metrics` 指标采集与暴露 |
| [Cobra](https://github.com/spf13/cobra) & [Viper](https://github.com/spf13/viper) | CLI 子命令与严格配置加载 |
| [Zap](https://github.com/uber-go/zap) | 结构化日志 |
| [client-go](https://github.com/kubernetes/client-go) | Kubernetes 只读诊断（`pods` / `nodes` / `events` / `deployments`） |
| [golang.org/x/sync](https://pkg.go.dev/golang.org/x/sync/errgroup) | 批量分析有界并发控制 |

## 开发与验证

```bash
# 运行全部单测（含竞态检测）
make test

# 运行代码格式化
make fmt

# 运行 golangci-lint（需本地安装 golangci-lint v2）
make lint

# 构建并测试样例单条分析 CLI
make analyze

# 构建 Docker 镜像
make docker-build
```

## License

本项目采用 [MIT License](LICENSE) 开源许可。
