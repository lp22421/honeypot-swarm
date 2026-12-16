# 蜜罐多 Agent 协作平台（DeceptionOps）

> 项目功能介绍与技术栈总结

| 项目 | 内容 |
|---|---|
| 项目名称 | 蜜罐多 Agent 协作平台（DeceptionOps） |
| 产品形态 | Web 安全分析平台：日志采集 + 多 Agent 分析 + 攻击链绘图 + 处置闭环 |
| 当前版本 | v0.2.0 |
| 文档日期 | 2026-12 |
| 代码规模 | 前后端约 140 个源码/构建文件，后端 249 个单元测试通过 |
| 默认模型 | Fake 规则模型，可切换 OpenAI 兼容真实模型 |
| 默认数据库 | SQLite（支持切换到 PostgreSQL） |

---

## 一、项目定位

蜜罐多 Agent 协作平台面向安全运营、攻防演练和蜜罐分析场景。

攻击者访问蜜罐后，平台将原始日志归一化为安全事件，再通过多个 Agent 协作完成：

```text
信息搜集 → 分析总结攻击链 → 最终攻击链式意图绘图
```

最终输出一份带证据链的攻击分析报告，并进一步生成处置建议与处置单。处置动作必须经过人工审批，当前执行阶段为模拟执行，全过程保留审计记录。

项目的核心设计目标是：

- **可协作**：多个 Agent 各司其职，通过强类型结果契约逐级传递；
- **可解释**：每条结论尽量关联真实事件 id；
- **可扩展**：支持自定义 Agent、Skill 规范和 MCP 工具；
- **可闭环**：从流量分析延伸到处置建议、人工审批、执行与审计；
- **可离线演示**：默认 Fake 模型即可运行，不依赖外部大模型服务。

---

## 二、功能总览

### 2.1 日志采集与事件归一化

- 支持 Cowrie SSH 蜜罐日志的增量采集；
- 支持 HTTP 访问日志（含 fastjson 攻击场景）；
- 将原始日志归一化为统一事件模型，包含来源 IP、账号、命令、阶段、严重度、事件类型等字段；
- 通过去重键实现幂等采集，避免重复事件；
- 根据 eventid 和命令内容识别攻击阶段；
- 支持 HTTP 真实流量与蜜罐日志的统一分析。

示例内容包括：

- SSH 暴力破解与会话登录；
- 登录后的侦察、权限确认、凭据访问、发现、数据收集、清理等行为；
- Fastjson 反序列化、Webshell、命令执行等典型攻击行为；
- 正常业务访问日志，用于误报识别。

### 2.2 三 Agent 协作

平台内置三个 Agent：

| Agent | Key | 职责 |
|---|---|---|
| 信息搜集 Agent | `observer` | 从流量中收集命令、登录、文件、网络等事实，整理成可核验的结构化观察结果 |
| 分析总结攻击链 Agent | `profiler` | 基于观察结果判断攻击链、攻击者类型、攻击手段与原理、最终意图、风险等级、IOC、TTP 和处置建议 |
| 最终攻击链式意图绘图 Agent | `designer` | 将攻击链渲染成包含来源、阶段、关键证据、最终意图和流向箭头的攻击链意图图 |

执行顺序：

```text
observer → profiler → designer
```

- 可按需选择要调用的 Agent；
- `profiler` 和 `designer` 会自动依赖前置 Agent 的结果；
- 每个 Agent 的进度、结果和错误在主会话中独立展示；
- 结果包含证据 id、置信度、风险等级、攻击手段、Skill 执行记录、MCP 工具调用记录等元数据。

### 2.3 主会话与任务下发

“主会话”负责导入流量并给子 Agent 下发任务，不再承担 Agent 分析结果本身的展示。

主要能力：

- 导入攻击记录或全流量；
- 创建一个主会话目标（选中的流量范围、攻击者或攻击记录）；
- 向一个或多个 Agent 下发分析任务；
- 将任务命令作为工作指令附加到 Agent 执行流程中；
- 各 Agent 的结果按 Agent 分页签展示，彼此独立；
- 支持历史任务折叠；默认展示最新任务，可展开查看同范围历史任务；
- Agent 结果中展示：
  - 攻击手段与原理；
  - 攻击链摘要；
  - 风险等级与置信度；
  - **严格执行 Skill** 标签及已装载的 Skill；
  - **MCP 工具** 调用记录，包括调用的服务器/工具、原因和返回结果；
  - 攻击链意图图 SVG/PNG；
  - 任务命令、执行状态与错误信息。

### 2.4 全流量筛选与分析

“全流量”页面支持：

- 按时间范围、来源 IP、分类、采集会话等条件筛选；
- 自定义日期选择器；
- 勾选具体事件或批量选择；
- 使用选中的 `event_ids` 创建主会话并下发分析；
- 将选中的流量范围作为 Agent 的分析输入；
- 不写入普通 `AgentRun`，而是通过主会话任务独立执行；
- 后台执行并轮询进度，界面可实时查看任务状态。

### 2.5 全日志分析与误报识别

- 浏览采集到的全量事件；
- 展示事件对应的攻击阶段、命令、载荷与原始日志；
- 对疑似误报事件给出判断理由；
- 识别正常业务流量被阶段规则误判为异常的情况；
- 支持按攻击者、采集会话、事件类型等查看明细。

### 2.6 异常日志分析汇总

“异常日志分析”页面汇总全流量 Agent 的分析结果，解决重复任务与历史结果难以对比的问题。

主要能力：

- 按主会话和选择范围聚合分析记录；
- 同一范围的历史任务折叠显示，保留最新结果，并标注“同范围历史 N 次”；
- 旧版五 Agent 结果保留并标注“旧版五 Agent 结果”，避免历史信息丢失；
- 展示攻击手段与简单原理；
- 展示风险等级、意图、攻击者画像、IOC/TTP、处置建议；
- 展示攻击链意图图；
- 展示 `skills_applied` 以及 MCP 调用元数据；
- 支持从汇总页跳转到对应主会话任务与 Agent 页签。

其中旧版本角色名称（如旧版画像 Agent）会以兼容标识展示；新分析使用三 Agent 结构。

### 2.7 攻击手段识别与攻击链意图图

#### 攻击手段识别

分析总结攻击链 Agent 基于事件和观察结果识别攻击手段，当前覆盖的典型手段包括：

- SSH 暴力破解；
- SSH 有效账号登录；
- Fastjson 反序列化；
- Webshell；
- HTTP 命令执行；
- 凭据访问；
- 数据收集；
- 横向移动；
- 持久化；
- 防御规避；
- 侦察/探测；
- Web 探测等。

每种手段输出：

- 手段名称；
- 简单原理（面向防守人员的机制说明）；
- 优先级；
- 证据事件 id。

#### 攻击链意图图

- 使用纯 Python 生成独立 SVG；
- 包含起点、攻击阶段、最终意图节点和带箭头的连接线；
- 节点包含意图、风险、来源 IP、置信度等信息；
- 前端展示真实 SVG 流程图；
- 支持下载 SVG 与 PNG；
- 当 Agent 配置了 Skill 或 MCP 工具结果时，可由模型生成图注说明；
- 图结构本身由规则生成，Skill 主要约束图注和说明文本。

### 2.8 Skill 扩展

Skill 用于把管理员定义的分析报告规范、输出格式、证据要求等内容注入 Agent。

能力：

- Skill 增删改查；
- 启用/禁用；
- Skill 页面只维护 Skill 本身，不显示或选择“适用 Agent”；
- 新建 Skill 默认关联当前已有 Agent；之后新建 Agent 时按勾选绑定；
- 支持从 Markdown 文件导入；
- 支持手工填写 Skill；
- 强制注入系统提示词；
- Agent 结果记录 `skills_applied`；
- 在多个分析页面显示“严格执行 Skill”和 Skill 名称。

#### Markdown 导入

在 **设置 → Agent 配置 → Skill** 中点击“导入 Markdown”：

```markdown
---
name: 攻击报告格式规范
description: 统一攻击报告结构、证据引用、攻击手段与最终意图等
---

# 报告正文规范
...
```

解析规则：

- 支持 `.md` / `.markdown`；
- 解析 frontmatter 中的 `name` / `description`；
- 没有名称时使用文件名；
- Markdown 正文作为 Skill 内容；
- 正文上限 12000 字符；
- 文件大小上限 300KB。

#### 强制执行机制

已绑定且启用的 Skill 会在每次 LLM 调用时，以最高优先级的系统消息注入：

```text
【强制 Skill 规范 · 必须严格执行】
以下 Skill 规范由管理员配置，具有最高优先级。
...
```

实现上通过 `SkilledLLM` 包装器插入系统消息，同时保留 Agent 原有的结构化输出要求。

当前示例 Skill：

- [攻击报告格式规范](skills/attack-report-format.md)；
- 规范九节报告结构：结论摘要、攻击者与目标、攻击链还原、攻击手段与原理、最终意图、关键证据、IOC/TTP、影响与处置、证据缺口；
- 要求每个结论引用真实事件 id，区分 `[事实]`、`[推断]`、`[未知]`；
- 要求在保持调用方 JSON 字段结构的前提下，将报告规范写入 `narrative` / `report` / `summary` 等文本字段。

### 2.9 MCP 工具扩展与 Agent 自主调用

平台支持接入外部 MCP 工具，并允许每个 Agent 在主会话下发命令后自行判断是否需要调用。

#### MCP 管理

在 **设置 → Agent 配置 → MCP** 中可以：

- 添加 MCP 服务器；
- 配置传输方式：`http` / `sse` / `stdio`；
- 配置终点、启动命令、请求头、环境变量等高级选项；
- 启用/禁用、修改、删除；
- 新建 MCP 默认关联当前已有 Agent；
- 新建 Agent 时可以在表单里勾选对应 MCP；未勾选则不会绑定给该新 Agent。

#### Agent 级自主判断与调用

主会话下发命令后，每个绑定了 MCP 的 Agent 独立执行：

1. 发现其绑定的、已启用的 MCP 工具；
2. 结合主会话命令、自身角色、事件上下文和工具 Schema，决定是否需要调用；
3. 输出调用决策（真实模型使用模型判断，Fake 模型使用关键词兜底规则模拟）；
4. 调用选中的工具；
5. 将工具结果注入 Agent 的分析上下文；
6. 在结果中写入 `mcp_calls`、`mcp_tools`、`mcp_servers`、`mcp_errors` 等元数据。

约束与保护：

- 每个 Agent 每次最多调用 3 个工具；
- 工具结果会截断后注入，避免上下文过大；
- 工具调用失败不会阻断 Agent 其他分析；
- MCP 工具只读优先，工具返回作为分析辅助，不替代本地事件证据。

#### MCP 客户端实现

MCP 客户端为自研、仅依赖 Python 标准库的 JSON-RPC 2.0 客户端，支持：

| 传输方式 | 说明 |
|---|---|
| `http` | Streamable HTTP，兼容 JSON 与 SSE 响应 |
| `sse` | 旧版 HTTP+SSE，事件流接收响应 |
| `stdio` | 启动子进程，通过标准输入输出按行收发 JSON-RPC |

支持会话初始化、协议版本协商、`tools/list`、`tools/call`、分页工具列表、SSE/stdio 响应解析等。

当前演示环境接入的示例 MCP：

- **countermap**：MITRE ATT&CK / D3FEND / ATLAS 本地只读知识库；
- 提供 `search`、`lookup`、`technique_context`、`countermeasures`、`crosswalk`、`coverage_gaps` 等工具；
- 主会话命令示例：

```text
请分析本次 SSH 攻击链，识别攻击技术，并查询 T1110.001 的技术上下文和缓解措施。
```

三个内置 Agent 各自判断并调用了 `coverage_gaps`、`search`、`technique_context`，在结果页展示工具调用记录和返回值。

### 2.10 处置闭环

- 分析总结攻击链 Agent 给出处置建议；
- 将建议整理成处置单；
- 管理员人工审批；
- 执行阶段当前为 **dry-run 模拟执行**；
- 记录处置动作、审批结果和审计信息；
- 处置内容优先读取 `profiler` 结果，同时兼容旧版 `intel` 结果。

### 2.11 系统设置

**通用设置**提供全局运行时开关：

- 版本信息；
- 约束注入；
- 流量捕获；
- 实验功能；
- 网络搜索；
- 自动绑定流量；
- 全局代理；
- Python 解释器。

**Agent 配置**提供：

- LLM API 配置（provider、Base URL、API Key、模型、超时、重试）；
- 每个 Agent 使用 fast / strong 模型的选择；
- LLM 连接测试；
- Agent 增加/删除/启停；
- 恢复内置 Agent；
- 左侧子菜单：MCP、Skill。

当前版本没有单独的修改密码页面；内置账号口令用于演示。

### 2.12 认证与权限

- 账号：`admin` / `analyst` / `viewer` 三种角色；
- 口令：PBKDF2-HMAC-SHA256，随机盐，200,000 轮；
- 令牌：HMAC-SHA256 签名的无状态 token，带过期时间；
- 读权限：viewer 及以上；
- 分析、下发任务：analyst 及以上；
- 系统配置、Agent 定义、MCP、Skill、处置审批：admin；
- 登录后通过前端路由守卫控制页面访问。

### 2.13 实时推送

- 使用 SSE 推送新采集事件；
- 分析进行时前端可以自动刷新/滚动；
- 主会话任务通过后台执行并轮询任务进度；
- 前端通过统一 API 客户端请求后端。

### 2.14 评测与测试

- 后端包含 249 个 Python `unittest` 单元测试；
- 测试覆盖：
  - Agent 契约与编排；
  - 信息搜集、分析总结、意图绘图；
  - 攻击手段识别；
  - 主会话任务与全流量选择；
  - Skill / MCP 扩展与强制注入；
  - 分析汇总去重与旧版兼容；
  - 处置闭环；
  - 认证与权限；
  - 日志解析与采集；
  - 评测指标。
- 前端使用 `vue-tsc --noEmit` 做类型检查，使用 `npm run build` 构建；
- 测试命令：

```bash
docker exec deceptionops-api python -m unittest discover -s tests
# Ran 249 tests ... OK
```

---

## 三、页面导航

左侧主导航顺序为：

1. 主会话
2. 全流量
3. 全日志分析
4. 异常日志分析
5. 设置
   - 通用设置
   - Agent 配置
     - MCP
     - Skill

此外还保留辅助明细页面：

- 诱捕会话；
- Agent 协作；
- 会话详情；
- 攻击者详情（按 IP）；
- 登录页。

![主会话结果示例](shots/import-conv-4-agent-observer.png)

---

## 四、系统架构与业务流程

```mermaid
flowchart LR
  A[Cowrie / HTTP 日志] --> B[采集器 / 归一化 / 去重]
  B --> C[(事件库)]
  C --> D[主会话 / 任务下发]
  D --> E[信息搜集 Agent]
  E --> F[分析总结攻击链 Agent]
  F --> G[最终攻击链式意图绘图 Agent]
  F --> H[处置建议]
  H --> I[处置单]
  I --> J[人工审批]
  J --> K[模拟执行]
  K --> L[审计]

  S[Skill 强制规范] -. 强制注入 .-> E
  S -. 强制注入 .-> F
  S -. 强制注入 .-> G

  M[MCP 工具] -. Agent 自主判断 .-> E
  M -. Agent 自主判断 .-> F
  M -. Agent 自主判断 .-> G
```

### 一次典型分析的流程

1. 采集器从 Cowrie、HTTP 日志或选中的全流量中读取数据；
2. 归一化为事件，写入数据库；
3. 用户在“全流量”或“主会话”中选择范围并创建任务；
4. 信息搜集 Agent 汇总可核验的事实；
5. 分析总结攻击链 Agent 读取观察结果，识别攻击手段、攻击链、风险、IOC、TTP 和最终意图；
6. 最终攻击链式意图绘图 Agent 生成攻击链意图图；
7. 分析结果进入主会话 Agent 页签、异常日志分析汇总、会话详情和攻击者分析页；
8. 分析建议生成处置单，进入人工审批与审计流程。

---

## 五、Agent 详细设计

### 5.1 信息搜集 Agent（observer）

- 输入：事件集合、主会话命令、上下文；
- 输出：结构化观察结果（Observation）；
- 重点：事实搜集、证据引用、阶段划分、命令与行为摘要；
- 不负责最终风险定级和处置判断；
- 如果配置了 Skill，按 Skill 规范组织收集结果；
- 如果配置了 MCP，先自主判断工具需求，再执行并把结果纳入分析。

### 5.2 分析总结攻击链 Agent（profiler）

原独立角色（critic / intel）的能力已合并进该 Agent。

主要输出：

- 攻击链摘要（`chain_summary`）；
- 攻击手段、原理与优先级；
- 最终意图与置信度；
- 风险等级；
- 攻击者类型；
- IOC、TTP；
- 处置建议；
- 审计式复核问题、置信度修正；
- 图注文本；
- `skills_applied`、`mcp_calls` 等扩展元数据。

### 5.3 最终攻击链式意图绘图 Agent（designer）

- 类：`IntentPlotAgent`；
- 输出：`AttackGraph`，包含 `nodes`、`edges`、`svg`；
- 使用规则生成节点、阶段和箭头；
- SVG 由 `backend/app/agents/flowchart.py` 生成；
- 当前端读取旧结果缺少 `svg` 时，可自动根据图结构补出 SVG；
- 当配置了 Skill 或 MCP 工具结果时，可调用 LLM 生成图注；
- 图结构不受 Skill 任意改写，Skill 只约束图注/说明文字。

---

## 六、技术栈

### 6.1 后端

| 技术 | 用途 |
|---|---|
| Python 3.10+（Docker 镜像使用 3.12） | 后端运行环境 |
| FastAPI | REST API、依赖注入、路由与 OpenAPI 文档 |
| Uvicorn | ASGI 服务 |
| SQLAlchemy 2.x | ORM 与数据库建模 |
| Pydantic 2.x | 请求/响应模型、数据校验 |
| Pydantic Settings + python-dotenv | 环境配置 |
| SQLite | 默认数据库 |
| PostgreSQL（可选） | 通过 `DATABASE_URL` 切换 |
| Alembic（预留） | 数据库迁移骨架 |
| Python `unittest` | 后端单元测试 |
| 标准库 HTTP/JSON/Subprocess/Threading | MCP 客户端与工具调用 |
| 标准库 `hashlib` / `hmac` | 口令哈希与令牌签名 |

### 6.2 前端

| 技术 | 用途 |
|---|---|
| Vue 3（Composition API） | 前端框架 |
| Vue Router 4 | 页面路由与登录守卫 |
| TypeScript | 类型安全 |
| Vite 6 | 开发与构建 |
| 原生 Fetch 封装 | 调用后端 API |
| SSE / EventSource | 实时事件推送 |
| 自定义 CSS | 暗色主题与页面样式 |
| Playwright Core | 文档截图脚本 |
| 无第三方 UI 组件库 | 界面为项目自定义实现 |

### 6.3 模型与工具链

| 技术 | 用途 |
|---|---|
| OpenAI 兼容 HTTP API | 可接入 DeepSeek、OpenAI 兼容服务等 |
| FakeLLM | 离线规则草稿模型，默认模式 |
| BaseLLM / BoundLLM | 模型路由与模型绑定 |
| InstructedLLM | 注入主会话工作命令 |
| SkilledLLM | 注入强制 Skill 规范 |
| ToolContextLLM | 注入 Agent 自主调用的 MCP 工具结果 |
| MCP JSON-RPC 2.0 | 工具发现与调用协议 |
| Streamable HTTP / SSE / stdio | MCP 传输方式 |
| 纯 Python SVG | 攻击链意图图生成 |
| 前端 Canvas | SVG 转 PNG 下载 |

### 6.4 部署与运维

| 技术 | 用途 |
|---|---|
| Docker / Docker Compose | 容器化部署 |
| Python 3.12-slim | 后端容器基础镜像 |
| 前端构建产物同源托管 | 后端挂载 `frontend/dist`，减少跨域 |
| systemd（服务器部署） | 进程守护与开机自启 |
| Nginx（可选） | 反向代理 |
| Markdown | 需求、阶段验收、评测和部署文档 |

### 6.5 接口与数据约定

- 成功：直接返回业务对象；
- 失败：统一错误结构：

```json
{
  "error": {
    "code": "ERROR_CODE",
    "message": "错误说明",
    "detail": {}
  },
  "request_id": "..."
}
```

- 主要 API 路由分组：
  - `/api/auth`：登录、当前用户；
  - `/api/sessions` / `/api/events` / `/api/agents`：会话、事件与 Agent 运行；
  - `/api/imports`：日志导入；
  - `/api/main-sessions` / `/api/main-tasks`：主会话与任务；
  - `/api/attackers` / `/api/analysis-summary`：攻击者分析与汇总；
  - `/api/dispositions`：处置单、审批、执行、审计；
  - `/api/agent-defs` / `/api/skills` / `/api/mcp-servers`：Agent、Skill、MCP 配置；
  - `/api/settings` / `/api/system-settings`：模型与系统设置；
  - `/api/stream`：SSE；
  - `/api/health`：健康检查。

---

## 七、关键数据与结果字段

### 7.1 证据与分析

- 事件 id：平台真实事件主键；
- 攻击阶段：侦察、初始访问、执行、持久化、权限提升、防御规避、凭据访问、发现、横向移动、数据收集、数据外传、影响/清理；
- 分析结果字段：
  - `attack_method`：主攻击手段；
  - `attack_method_principle`：主攻击手段原理；
  - `attack_techniques`：攻击手段列表；
  - `chain_summary`：攻击链摘要；
  - `risk_level` / `risk_label`：风险等级；
  - `iocs` / `ttps` / `actions`：IOC、TTP 与处置建议；
  - `confidence`：置信度；
  - `narrative`：报告正文；
  - `evidence` / 事件 id：证据引用。

### 7.2 Skill 与 MCP 元数据

- `skills_applied`：本次实际装载的 Skill 名称；
- `mcp_calls`：MCP 工具调用记录；
- `mcp_tools`：本次发现并考虑的工具；
- `mcp_servers`：绑定的 MCP 服务器；
- `mcp_errors`：发现/调用错误。

### 7.3 攻击链图

`AttackGraph` 包含：

- `title` / `narrative`；
- `nodes`：节点；
- `edges`：边；
- `svg`：服务端生成的完整 SVG 字符串。

---

## 八、目录结构

```text
backend/
  app/
    agents/        三 Agent、编排器、契约、SVG 绘图
    collectors/    Cowrie / HTTP 日志采集与解析
    core/          配置、认证、错误处理、中间件
    eval/          合成数据与评测
    llm/           模型客户端、Fake 模型、包装器
    routers/       FastAPI 路由
    services/      分析汇总、处置、Skill、MCP 等
  data/            示例日志与评测数据
  migrations/      Alembic 迁移骨架
  tests/           249 个单元测试
  Dockerfile
  docker-compose.yml
  requirements.txt
  .env.example

frontend/
  src/
    views/         主会话、全流量、全日志、异常日志、设置等页面
    components/    攻击链图、日期选择器等
    api/           接口客户端与类型
  dist/            已构建的前端静态产物
  package.json
  vite.config.ts

docs/
  部署文档、阶段验收、评测报告、演示说明
  skills/          示例 Skill
  shots/           界面截图

deploy/            一键部署脚本
honeypot-lab/      Cowrie 配置、攻击演示脚本、样例日志
scripts/           辅助脚本（如 countermap 知识库构建）
```

---

## 九、部署与运行

### 9.1 Docker 方式

```bash
cp backend/.env.example backend/.env
cd backend
docker compose up -d --build
```

- 后端：`http://127.0.0.1:8000`
- 接口文档：`http://127.0.0.1:8000/docs`
- 前端由后端同源托管（挂载 `frontend/dist`）；
- `honeypot-lab` 可按需启动 Cowrie 蜜罐；
- 当前 `.env` 默认使用 Fake 模型；接入真实模型需配置：

```env
LLM_PROVIDER=openai
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_API_KEY=sk-...
LLM_MODEL_FAST=deepseek-chat
LLM_MODEL_STRONG=deepseek-chat
```

### 9.2 systemd 方式

服务器演示环境使用独立虚拟环境运行 Uvicorn，并将前端构建产物复制到后端静态目录，由 systemd 管理进程和开机自启。

### 9.3 首次启动

- 自动创建数据库表；
- 初始化内置账号：`admin` / `analyst` / `viewer`（口令见 README，上线前必须修改）；
- 初始化三个内置 Agent；
- 可导入 Cowrie/HTTP 样例日志；
- 可在 Skill 页面导入 `docs/skills/attack-report-format.md`；
- 可在 MCP 页面添加外部 MCP 服务器（如 countermap）。

---

## 十、已知边界与后续方向

### 当前边界

1. **处置执行是 dry-run**：未接真实防火墙、EDR 或主机隔离接口。
2. **蜜罐覆盖范围有限**：单机 Cowrie 主要覆盖侦察、爆破、登录、发现、凭据访问、收集、清理；不覆盖横向移动、提权、影响，相关结论会提示证据不足。
3. **默认 Fake 模型**：用于离线演示和测试；攻击手段、攻击链、报告质量与真实模型存在差异；此时 MCP 决策使用关键词兜底规则，接入真实 LLM 后才由模型自行判断。
4. **Skill 强制执行的边界**：通过高优先级系统提示词实现强制约束，但最终行为仍受模型能力影响；并非程序化逐条验证 Skill 内容。
5. **MCP 工具可信度**：外部 MCP 工具来自第三方，生产环境应优先使用只读工具，并限制网络、文件与密钥权限。
6. **演示账号安全**：默认演示口令和默认 `SECRET_KEY` 仅适合演示，上线前必须更换。

### 后续方向

- 接入真实大模型并评估报告质量；
- 扩展更多安全 MCP 工具和只读威胁情报源；
- 增加真实防火墙/EDR 处置适配器；
- 多蜜罐、多传感器与多租户；
- 更丰富的误报识别与检测规则；
- 增加 Skill 规范的质量校验与自动化评测；
- 强化审计、告警通知和长期运行可观测性。

---

## 十一、总结

蜜罐多 Agent 协作平台是一个从“蜜罐日志”到“可执行处置建议”的端到端安全分析原型：

- 以 **日志采集 → 三 Agent 协作 → 攻击链意图图 → 处置闭环** 为主线；
- 以 **证据链和人工审批** 保证可解释性与安全性；
- 以 **Skill 强制规范** 和 **MCP 自主工具调用** 扩展分析能力；
- 以后端 FastAPI + 前端 Vue 3 的工程化方式提供完整可视化界面。

项目已经覆盖从流量选择、多 Agent 分析、异常汇总、技能与工具扩展到处置审计的完整链路，适合作为安全运营自动化与 Agent 协作方向的演示原型与后续产品化基础。
