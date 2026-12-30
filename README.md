# Alert Analysis Agent

基于 [Eino ADK](https://github.com/cloudwego/eino) 的 SRE 告警分析智能体，支持 RAG 增强、告警风暴识别、多轮对话和通知集成。

> **项目定位**：个人脱敏开源原型版本，用于验证基于 CloudWeGo Eino 的告警风暴滑动窗口聚合、RAG 历史故障案例检索与只读智能排障架构（企业级实践可按需扩展为确定性 DAG 并行采集 + 独立只读 MCP Server 隔离层）。

## 功能特性

### V1 核心功能
- **Eino ADK Agent**：基于 ReAct 模式的智能告警分析
- **Prometheus 查询**：自动获取相关指标数据
- **Kubernetes 状态检查**：查询 Pod/Node 健康状态
- **Runbook 关联**：匹配运维手册提供处置建议
- **结构化输出**：JSON 格式的根因分析和处置建议

### V2 增强功能
- **RAG 增强**：检索历史告警和故障案例，参考过去的根因分析
- **告警风暴识别**：滑动窗口聚合相关告警，自动升级严重性
- **多轮对话**：Session 管理，支持追问深入分析
- **通知集成**：飞书/Slack/钉钉多平台推送

## 快速开始

### 1. 安装依赖

```bash
go mod tidy
```

### 2. 配置

```bash
cp config.example.yaml config.yaml
# 编辑 config.yaml，填入 LLM API Key 和 Prometheus 地址
```

### 3. 构建

```bash
make build
```

### 4. 启动服务

```bash
# V1 基础版
./bin/alert-agent serve -c config.yaml

# V2 增强版（启用 RAG、Session、聚合、通知）
./bin/alert-agent serve -c config.yaml --v2
```

### 5. 发送告警

```bash
curl -X POST http://localhost:8080/webhook/alertmanager \
  -H 'Content-Type: application/json' \
  -d @examples/sample-alert.json
```

## 项目结构

```
alert-analysis-agent/
├── cmd/alert-agent/          # CLI 入口
├── internal/
│   ├── agent/                # Eino ADK Agent（V1 + V2）
│   ├── aggregator/           # 告警聚合和风暴识别
│   ├── config/               # 配置管理
│   ├── model/                # 数据模型
│   ├── notifier/             # 飞书/Slack/钉钉通知
│   ├── rag/                  # RAG 检索增强
│   ├── server/               # HTTP API
│   ├── session/              # 多轮对话 Session 管理
│   └── tools/                # Prometheus/K8s/Runbook Tools
├── historical-alerts/        # 历史告警数据（RAG）
├── incident-cases/           # 故障案例库（RAG）
├── runbooks/                 # 运维手册
├── examples/                 # 示例数据
└── docs/                     # 文档
```

## 核心依赖

| 依赖 | 用途 |
|------|------|
| [Eino](https://github.com/cloudwego/eino) | LLM Agent 框架 |
| [Gin](https://github.com/gin-gonic/gin) | HTTP Server |
| [Cobra](https://github.com/spf13/cobra) | CLI |
| [Viper](https://github.com/spf13/viper) | 配置管理 |
| [Zap](https://github.com/uber-go/zap) | 结构化日志 |

## 架构设计

```
Alertmanager Webhook ──→ HTTP Server (Gin)
                              │
                              ▼
                    AlertAnalyzer (Eino ADK)
                    ┌──────────────────────┐
                    │ ChatModelAgent       │
                    │ ├─ System Prompt     │
                    │ ├─ prometheus_query  │
                    │ ├─ kubernetes_status │
                    │ ├─ runbook_lookup    │
                    │ └─ search_historical │
                    │                      │
                    │ ReAct: 思考→调用工具  │
                    │ →观察→再思考→输出    │
                    └──────────────────────┘
                              │
                              ▼
                    AnalysisResult (JSON)
```

## V2 API

### RAG 增强分析
```bash
POST /api/analyze/v2
```

### 批量分析 + 告警聚合
```bash
POST /api/analyze/batch
```

### 多轮对话
```bash
POST /api/chat
POST /api/chat/:session_id
```

## 配置示例

```yaml
server:
  addr: ":8080"
  timeout: 45s

llm:
  api_key: "sk-your-key"
  base_url: "https://api.openai.com/v1"
  model: "gpt-4o"
  temperature: 0.3

prometheus:
  address: "http://prometheus:9090"

# V2: RAG 增强
rag:
  enabled: true
  directories:
    - ./historical-alerts
    - ./incident-cases
  cache_ttl: 5m

# V2: 多轮对话
session:
  enabled: true
  store: file
  directory: ./sessions
  ttl: 24h

# V2: 告警聚合
aggregator:
  enabled: true
  window_duration: 5m

# V2: 通知集成
notification:
  enabled: true
  platforms:
    - type: feishu
      webhook_url: "https://open.feishu.cn/open-apis/bot/v2/hook/xxx"
      enabled: true
```

## 开发

```bash
# 运行测试
make test

# 代码检查
make lint

# 格式化代码
make fmt

# Docker 构建
make docker-build
```

## 文档

- [V1 项目概览](docs/PROJECT_OVERVIEW.md)
- [V2 完整使用指南](docs/V2_GUIDE.md)

## License

MIT
