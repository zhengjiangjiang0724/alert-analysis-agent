# Alert Analysis Agent V2 — 增强版告警分析智能体

> 基于 Eino ADK 的 SRE 告警分析 Agent V2，支持 RAG 增强、告警风暴识别、多轮对话和通知集成

## V2 新增功能

### 1. **RAG 增强 (Retrieval-Augmented Generation)**
- 检索历史告警和故障案例，参考过去的根因分析和处置方案
- 支持本地文件存储（JSON 告警 + Markdown 案例）
- 关键词匹配 + 元数据相似度评分
- TTL 缓存避免重复读取

### 2. **告警风暴识别 (Alert Aggregation)**
- 滑动窗口聚合相关告警（默认 5 分钟窗口）
- 指纹去重，减少重复告警
- 模式识别：`same_pod` / `same_namespace` / `same_node` / `cascade`
- 自动升级严重性（3+ 告警 → critical）

### 3. **多轮对话 (Multi-turn Conversation)**
- Session 管理，支持追问深入分析
- 内存存储（MVP）或文件存储（生产）
- TTL 自动过期（默认 24 小时）
- 完整对话历史传递给 LLM

### 4. **通知集成 (Notification)**
- 飞书/Lark 交互卡片
- Slack Block Kit 消息
- 钉钉 Markdown 消息
- 多平台并行推送，部分失败不影响其他
- 3 次重试 + 指数退避

## 架构设计

```
                    ┌─────────────────────────────────────┐
                    │       Alert Analysis Agent V2        │
                    └─────────────────────────────────────┘
                                      │
        ┌─────────────────────────────┼─────────────────────────────┐
        │                             │                             │
        ▼                             ▼                             ▼
┌───────────────┐          ┌──────────────────┐          ┌─────────────────┐
│   V1 Analyzer │          │  V2 Enhancements │          │   Notification  │
│  (Eino ADK)   │          │                  │          │                 │
├───────────────┤          ├──────────────────┤          ├─────────────────┤
│ • Prometheus  │          │ • RAG Retriever  │          │ • Feishu Card   │
│ • Kubernetes  │          │ • Aggregator     │          │ • Slack Blocks  │
│ • Runbook     │          │ • Session Store  │          │ • DingTalk MD   │
│ • ReAct Loop  │          │ • V2 Runner      │          │ • Multi-notify  │
└───────────────┘          └──────────────────┘          └─────────────────┘
```

## 快速开始

### 1. 配置 V2 功能

```yaml
# config.yaml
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
  store: file  # memory 或 file
  directory: ./sessions
  ttl: 24h
  max_sessions: 1000

# V2: 告警聚合
aggregator:
  enabled: true
  window_duration: 5m
  min_alerts_for_escalation: 3

# V2: 通知集成
notification:
  enabled: true
  platforms:
    - type: feishu
      webhook_url: "YOUR_FEISHU_WEBHOOK_URL"
      enabled: true
      timeout: 10s
    - type: slack
      webhook_url: "https://hooks.slack.com/services/xxx"
      enabled: true
      timeout: 10s
    - type: dingtalk
      webhook_url: "YOUR_DINGTALK_WEBHOOK_URL"
      enabled: true
      timeout: 10s
```

### 2. 启动 V2 服务

```bash
# 构建
make build

# 启动 V2（自动检测配置）
./bin/alert-agent serve -c config.yaml

# 或者显式启用 V2
./bin/alert-agent serve -c config.yaml --v2

# 使用命令行参数覆盖配置
./bin/alert-agent serve -c config.yaml \
  --v2 \
  --rag-dirs "./historical-alerts,./incident-cases" \
  --enable-session \
  --enable-aggregator \
  --aggregator-window 10m \
  --notifier "feishu:YOUR_FEISHU_URL,slack:YOUR_SLACK_URL"
```

### 3. 使用 V2 API

#### 3.1 RAG 增强分析

```bash
curl -X POST http://localhost:8080/api/analyze/v2 \
  -H 'Content-Type: application/json' \
  -d '{
    "alertname": "HighCPUUsage",
    "severity": "critical",
    "namespace": "production",
    "pod": "api-server-7d8f9c-x2k4p",
    "annotations": {
      "summary": "CPU usage above 95%",
      "description": "Pod has been using 95%+ CPU for 10 minutes"
    }
  }'
```

**响应示例：**
```json
{
  "alert": { ... },
  "severityAssessment": "严重告警：CPU 持续高负载影响服务可用性",
  "rootCauseHypothesis": "根据历史案例 CASE-2024-001，相似问题由内存泄漏导致 GC 频繁触发",
  "relatedMetrics": [
    "CPU 使用率: 97%",
    "内存使用率: 89%",
    "GC 暂停时间 p99: 2.3s"
  ],
  "suggestedActions": [
    "1. 立即重启 Pod 缓解症状",
    "2. 检查最近部署的代码变更",
    "3. 参考历史案例 CASE-2024-001 的修复方案"
  ],
  "confidenceScore": 0.88,
  "analysisTime": "2025-01-15T10:45:00Z",
  "historicalCases": [
    {
      "id": "CASE-2024-001",
      "title": "API Server 内存泄漏导致 CPU 飙升",
      "similarity": 0.92
    }
  ]
}
```

#### 3.2 批量分析 + 告警风暴识别

```bash
curl -X POST http://localhost:8080/api/analyze/batch \
  -H 'Content-Type: application/json' \
  -d '{
    "alerts": [
      {"alertname": "HighCPUUsage", "pod": "api-1", ...},
      {"alertname": "HighMemoryUsage", "pod": "api-1", ...},
      {"alertname": "PodRestarting", "pod": "api-1", ...},
      {"alertname": "HighLatency", "namespace": "production", ...}
    ]
  }'
```

**响应示例：**
```json
{
  "results": [ ... ],
  "groups": [
    {
      "group_id": "grp_abc123",
      "pattern": "same_pod",
      "severity": "critical",
      "count": 3,
      "start_time": "2025-01-15T10:30:00Z",
      "end_time": "2025-01-15T10:35:00Z",
      "alerts": ["api-1 HighCPUUsage", "api-1 HighMemoryUsage", "api-1 PodRestarting"]
    }
  ],
  "summary": {
    "total_alerts": 4,
    "analyzed_count": 2,
    "group_count": 1,
    "reduction_ratio": 0.5
  }
}
```

#### 3.3 多轮对话

```bash
# 第一轮：初始分析
curl -X POST http://localhost:8080/api/chat \
  -H 'Content-Type: application/json' \
  -d '{
    "message": "分析这个告警：HighCPUUsage in pod api-1"
  }'

# 响应：{"session_id": "sess_xyz789", "result": {...}}

# 第二轮：追问
curl -X POST http://localhost:8080/api/chat/sess_xyz789 \
  -H 'Content-Type: application/json' \
  -d '{
    "message": "请详细解释为什么 GC 会导致 CPU 升高？"
  }'

# 第三轮：继续深入
curl -X POST http://localhost:8080/api/chat/sess_xyz789 \
  -H 'Content-Type: application/json' \
  -d '{
    "message": "如何预防这类问题再次发生？"
  }'
```

#### 3.4 CLI 多轮对话

```bash
# 开始新对话
echo "分析 HighCPUUsage 告警" | ./bin/alert-agent chat
# 输出：Session ID: sess_abc123
#       Agent: 根据分析...

# 继续对话
echo "请查看相关的 Prometheus 指标" | ./bin/alert-agent chat -s sess_abc123
# 输出：Agent: 查询到以下指标...

# 再追问
echo "如何优化这些指标？" | ./bin/alert-agent chat -s sess_abc123
# 输出：Agent: 建议采取以下措施...
```

## 模块详解

### RAG Retriever

**文件结构：**
```
historical-alerts/
├── 2024-01-15-highcpu.json
├── 2024-01-20-oom.json
└── 2024-02-01-network.json

incident-cases/
├── CASE-2024-001.md
├── CASE-2024-002.md
└── CASE-2024-003.md
```

**案例文件格式 (Markdown + Front Matter)：**
```markdown
---
id: CASE-2024-001
alertname: HighCPUUsage
severity: critical
timestamp: 2024-01-15T10:30:00Z
resolution_time: 45m
root_cause: 内存泄漏导致 GC 频繁
---

# API Server 内存泄漏导致 CPU 飙升

## 问题描述
Pod api-server-7d8f9c 持续 CPU 使用率 > 95%，伴随 OOMKilled 重启。

## 根因分析
最近部署的版本引入了未关闭的 HTTP 连接，导致内存泄漏...

## 处置步骤
1. 回滚到上一版本
2. 检查连接池配置
3. 添加内存泄漏检测

## 经验教训
- 部署前必须运行内存压力测试
- 添加连接数监控告警
```

**相似度评分算法：**
- 元数据匹配（alertname, severity）：权重 2.0
- 内容关键词匹配：权重 1.0
- 停用词过滤（the, a, is, in 等）
- 归一化到 [0, 1] 区间

### Alert Aggregator

**聚合算法流程：**
```
1. 指纹去重 → 移除完全相同的告警
2. 时间排序 → 按 StartsAt 排序
3. 分组 → 按 (namespace, pod/node) 分组
4. 滑动窗口合并 → 窗口内重叠的组合并
5. 模式检测 → 识别 same_pod/same_node/cascade 等模式
6. 严重性计算 → max(severity) 或升级到 critical
```

**模式识别规则：**
- `same_pod`: 同一 Pod 的多个告警
- `same_node`: 同一 Node 上多个 Pod 的告警
- `same_namespace`: 同一 Namespace 跨 Pod 的告警
- `cascade`: 依赖链告警（通过 `depends_on` / `caused_by` 标签或时间顺序推断）

**严重性升级：**
- 默认：取组内所有告警的最大严重性
- 升级条件：组内告警数 ≥ 3 → 自动升级为 `critical`

### Session Store

**内存存储 (MemoryStore)：**
- 线程安全（sync.RWMutex）
- TTL 自动过期（默认 24 小时）
- 最大会话数限制（默认 1000，LRU 淘汰）
- 定期清理 goroutine

**文件存储 (FileStore)：**
- JSON 文件持久化
- 原子写入（temp + rename）
- index.json 索引文件加速查找
- 自动重建索引

### Notifier

**飞书卡片示例：**
```json
{
  "msg_type": "interactive",
  "card": {
    "header": {
      "title": {"tag": "plain_text", "content": "🚨 HighCPUUsage - Critical"},
      "template": "red"
    },
    "elements": [
      {
        "tag": "div",
        "text": {"tag": "lark_md", "content": "**基本信息**\n告警: HighCPUUsage\nPod: api-1\n持续: 15m"}
      },
      {
        "tag": "div",
        "text": {"tag": "lark_md", "content": "**根因假设**\n内存泄漏导致 GC 频繁触发"}
      },
      {
        "tag": "action",
        "actions": [
          {
            "tag": "button",
            "text": {"tag": "plain_text", "content": "查看详情"},
            "url": "http://localhost:8080/api/sessions/sess_xyz789"
          }
        ]
      }
    ]
  }
}
```

## 性能优化

### RAG 缓存
```yaml
rag:
  cache_ttl: 5m  # 5 分钟内相同查询直接返回缓存结果
```

### 批量分析并行
- AnalyzeBatch 内部并行分析多个告警
- 使用 goroutine 池控制并发数（默认 10）

### 通知超时控制
```yaml
notification:
  platforms:
    - timeout: 10s  # 单个通知超时
```

## 监控指标

```promql
# 分析请求数
alert_analysis_requests_total{version="v2"}

# 分析延迟
alert_analysis_duration_seconds{version="v2",quantile="0.95"}

# RAG 命中率
alert_rag_cache_hit_total / alert_rag_query_total

# 告警聚合压缩率
alert_aggregator_reduction_ratio

# 通知成功率
alert_notification_success_total / alert_notification_total

# Session 活跃数
alert_session_active_count
```

## 演进路线

### V3 — 生产级
- [ ] **向量数据库 RAG**：接入 Milvus / Qdrant，支持语义检索
- [ ] **多 Agent 协作**：用 Eino DeepAgent 拆分专业子 Agent
- [ ] **自动修复**：低风险操作自动执行（重启 Pod、扩容）
- [ ] **审计日志**：全链路 trace + 分析结果持久化到 ES
- [ ] **评估体系**：分析准确率、处置时效、Agent 幻觉率
- [ ] **权限控制**：RBAC + 操作审批（Human-in-the-Loop）

## 故障排查

### RAG 未命中历史案例
```bash
# 检查 RAG 目录是否正确
ls -la ./historical-alerts/
ls -la ./incident-cases/

# 检查文件格式
cat ./incident-cases/CASE-2024-001.md | head -20

# 查看日志
tail -f /var/log/alert-agent.log | grep -i rag
```

### 告警聚合过度
```yaml
# 调整窗口大小
aggregator:
  window_duration: 2m  # 从 5m 减小到 2m
  min_alerts_for_escalation: 5  # 提高升级阈值
```

### Session 丢失
```bash
# 检查 Session 目录
ls -la ./sessions/
cat ./sessions/index.json | jq .

# 切换为文件存储
session:
  store: file  # 而不是 memory
```

### 通知发送失败
```bash
# 测试 Webhook URL
curl -X POST "YOUR_FEISHU_WEBHOOK_URL" \
  -H 'Content-Type: application/json' \
  -d '{"msg_type":"text","content":{"text":"test"}}'

# 查看重试日志
tail -f /var/log/alert-agent.log | grep -i notifier
```

## 最佳实践

1. **RAG 数据质量**
   - 定期清理过时的历史案例（> 6 个月）
   - 案例必须包含完整的根因分析和处置步骤
   - 使用统一的 Front Matter 格式

2. **告警聚合调优**
   - 根据业务特点调整窗口大小
   - 监控聚合压缩率，理想值 30-70%
   - 定期审查模式识别规则

3. **Session 管理**
   - 生产环境使用文件存储而非内存存储
   - 设置合理的 TTL（24h 适用于大多数场景）
   - 监控活跃 Session 数，避免内存溢出

4. **通知策略**
   - 关键告警才发送通知，避免告警疲劳
   - 使用 MultiNotifier 实现多平台冗余
   - 设置合理的超时和重试策略

5. **性能监控**
   - 监控分析延迟 P95，目标 < 30s
   - 监控 RAG 缓存命中率，目标 > 50%
   - 监控通知成功率，目标 > 95%
