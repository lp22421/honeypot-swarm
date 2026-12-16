README.md
蜜罐多 Agent 协作平台（DeceptionOps）
项目功能介绍与技术栈总结

项目	内容
项目名称	蜜罐多 Agent 协作平台（DeceptionOps）
产品形态	Web 安全分析平台：日志采集 + 多 Agent 分析 + 攻击链绘图 + 处置闭环
当前版本	v0.2.0
文档日期	2026-12
代码规模	前后端约 140 个源码/构建文件，后端 249 个单元测试通过
默认模型	Fake 规则模型，可切换 OpenAI 兼容真实模型
默认数据库	SQLite（支持切换到 PostgreSQL）
一、项目定位
蜜罐多 Agent 协作平台面向安全运营、攻防演练和蜜罐分析场景。

攻击者访问蜜罐后，平台将原始日志归一化为安全事件，再通过多个 Agent 协作完成：

信息搜集 → 分析总结攻击链 → 最终攻击链式意图绘图
最终输出一份带证据链的攻击分析报告，并进一步生成处置建议与处置单。处置动作必须经过人工审批，当前执行阶段为模拟执行，全过程保留审计记录。

项目的核心设计目标是：

可协作：多个 Agent 各司其职，通过强类型结果契约逐级传递；
可解释：每条结论尽量关联真实事件 id；
可扩展：支持自定义 Agent、Skill 规范和 MCP 工具；
可闭环：从流量分析延伸到处置建议、人工审批、执行与审计；
可离线演示：默认 Fake 模型即可运行，不依赖外部大模型服务。
二、功能总览
2.1 日志采集与事件归一化
支持 Cowrie SSH 蜜罐日志的增量采集；
支持 HTTP 访问日志（含 fastjson 攻击场景）；
将原始日志归一化为统一事件模型，包含来源 IP、账号、命令、阶段、严重度、事件类型等字段；
通过去重键实现幂等采集，避免重复事件；
根据 eventid 和命令内容识别攻击阶段；
支持 HTTP 真实流量与蜜罐日志的统一分析。
示例内容包括：

SSH 暴力破解与会话登录；
登录后的侦察、权限确认、凭据访问、发现、数据收集、清理等行为；
Fastjson 反序列化、Webshell、命令执行等典型攻击行为；
正常业务访问日志，用于误报识别。
2.2 三 Agent 协作
平台内置三个 Agent：

Agent	Key	职责
信息搜集 Agent	observer	从流量中收集命令、登录、文件、网络等事实，整理成可核验的结构化观察结果
分析总结攻击链 Agent	profiler	基于观察结果判断攻击链、攻击者类型、攻击手段与原理、最终意图、风险等级、IOC、TTP 和处置建议
最终攻击链式意图绘图 Agent	designer	将攻击链渲染成包含来源、阶段、关键证据、最终意图和流向箭头的攻击链意图图
执行顺序：

observer → profiler → designer
可按需选择要调用的 Agent；
profiler 和 designer 会自动依赖前置 Agent 的结果；
每个 Agent 的进度、结果和错误在主会话中独立展示；
结果包含证据 id、置信度、风险等级、攻击手段、Skill 执行记录、MCP 工具调用记录等元数据。
2.3 主会话与任务下发
“主会话”负责导入流量并给子 Agent 下发任务，不再承担 Agent 分析结果本身的展示。

主要能力：

导入攻击记录或全流量；
创建一个主会话目标（选中的流量范围、攻击者或攻击记录）；
向一个或多个 Agent 下发分析任务；
将任务命令作为工作指令附加到 Agent 执行流程中；
各 Agent 的结果按 Agent 分页签展示，彼此独立；
支持历史任务折叠；默认展示最新任务，可展开查看同范围历史任务；
Agent 结果中展示：
攻击手段与原理；
攻击链摘要；
风险等级与置信度；
严格执行 Skill 标签及已装载的 Skill；
MCP 工具 调用记录，包括调用的服务器/工具、原因和返回结果；
攻击链意图图 SVG/PNG；
任务命令、执行状态与错误信息。
2.4 全流量筛选与分析
7.3 攻击链图
AttackGraph 包含：

title / narrative；
nodes：节点；
edges：边；
svg：服务端生成的完整 SVG 字符串。
八、目录结构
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
九、部署与运行
9.1 Docker 方式
cp backend/.env.example backend/.env
cd backend
docker compose up -d --build
后端：http://127.0.0.1:8000
接口文档：http://127.0.0.1:8000/docs
前端由后端同源托管（挂载 frontend/dist）；
honeypot-lab 可按需启动 Cowrie 蜜罐；
当前 .env 默认使用 Fake 模型；接入真实模型需配置：
LLM_PROVIDER=openai
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_API_KEY=sk-...
LLM_MODEL_FAST=deepseek-chat
LLM_MODEL_STRONG=deepseek-chat
9.2 systemd 方式
服务器演示环境使用独立虚拟环境运行 Uvicorn，并将前端构建产物复制到后端静态目录，由 systemd 管理进程和开机自启。

9.3 首次启动
自动创建数据库表；
初始化内置账号：admin / analyst / viewer（口令见 README，上线前必须修改）；
初始化三个内置 Agent；
可导入 Cowrie/HTTP 样例日志；
可在 Skill 页面导入 docs/skills/attack-report-format.md；
可在 MCP 页面添加外部 MCP 服务器（如 countermap）。
十、已知边界与后续方向
当前边界
处置执行是 dry-run：未接真实防火墙、EDR 或主机隔离接口。
蜜罐覆盖范围有限：单机 Cowrie 主要覆盖侦察、爆破、登录、发现、凭据访问、收集、清理；不覆盖横向移动、提权、影响，相关结论会提示证据不足。
默认 Fake 模型：用于离线演示和测试；攻击手段、攻击链、报告质量与真实模型存在差异；此时 MCP 决策使用关键词兜底规则，接入真实 LLM 后才由模型自行判断。
Skill 强制执行的边界：通过高优先级系统提示词实现强制约束，但最终行为仍受模型能力影响；并非程序化逐条验证 Skill 内容。
MCP 工具可信度：外部 MCP 工具来自第三方，生产环境应优先使用只读工具，并限制网络、文件与密钥权限。
演示账号安全：默认演示口令和默认 SECRET_KEY 仅适合演示，上线前必须更换。
后续方向
接入真实大模型并评估报告质量；
扩展更多安全 MCP 工具和只读威胁情报源；
增加真实防火墙/EDR 处置适配器；
多蜜罐、多传感器与多租户；
更丰富的误报识别与检测规则；
增加 Skill 规范的质量校验与自动化评测；
强化审计、告警通知和长期运行可观测性。
十一、总结
蜜罐多 Agent 协作平台是一个从“蜜罐日志”到“可执行处置建议”的端到端安全分析原型：

以 日志采集 → 三 Agent 协作 → 攻击链意图图 → 处置闭环 为主线；
以 证据链和人工审批 保证可解释性与安全性；
以 Skill 强制规范 和 MCP 自主工具调用 扩展分析能力；
以后端 FastAPI + 前端 Vue 3 的工程化方式提供完整可视化界面。
项目已经覆盖从流量选择、多 Agent 分析、异常汇总、技能与工具扩展到处置审计的完整链路，适合作为安全运营自动化与 Agent 协作方向的演示原型与后续产品化基础。

