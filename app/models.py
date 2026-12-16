"""核心数据模型。"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class SessionRecord(Base):
    """一次诱捕会话。"""

    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), default="诱捕会话")
    sensor: Mapped[str] = mapped_column(String(64), default="hp-01")
    status: Mapped[str] = mapped_column(String(24), default="running")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)

    events: Mapped[list["EventRecord"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )


class EventRecord(Base):
    """归一化后的事件。"""

    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("dedup_key", name="uq_events_dedup_key"),
        Index("ix_events_stage", "stage"),
        Index("ix_events_type", "event_type"),
        Index("ix_events_session_ts", "session_id", "ts"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"), index=True)

    source: Mapped[str] = mapped_column(String(32), default="cowrie")
    sensor: Mapped[str] = mapped_column(String(64), default="")
    session_key: Mapped[str] = mapped_column(String(64), default="", index=True)

    eventid: Mapped[str] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(32), default="unknown", index=True)
    stage: Mapped[str] = mapped_column(String(32), default="unknown")
    severity: Mapped[int] = mapped_column(Integer, default=0)

    src_ip: Mapped[str] = mapped_column(String(64), default="")
    username: Mapped[str] = mapped_column(String(64), default="")
    command: Mapped[str] = mapped_column(Text, default="")

    raw: Mapped[str] = mapped_column(Text, default="")
    dedup_key: Mapped[str] = mapped_column(String(64), default="")

    ts: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)

    session: Mapped[SessionRecord] = relationship(back_populates="events")


class AgentRun(Base):
    """某个 Agent 在一次会话中的执行记录。"""

    __tablename__ = "agent_runs"
    __table_args__ = (UniqueConstraint("session_id", "agent", name="uq_agent_run"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"), index=True)
    agent: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(24), default="idle")   # idle/running/done/error
    progress: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text, default="")
    result: Mapped[str] = mapped_column(Text, default="")             # JSON 字符串
    started_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class CollectorState(Base):
    """采集器游标。"""

    __tablename__ = "collector_state"

    name: Mapped[str] = mapped_column(String(255), primary_key=True)
    offset: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)


class LLMCall(Base):
    """每次模型调用的记账（成本与延迟分析用）。"""

    __tablename__ = "llm_calls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(Integer, default=0, index=True)
    agent: Mapped[str] = mapped_column(String(32), default="")
    provider: Mapped[str] = mapped_column(String(32), default="")
    model: Mapped[str] = mapped_column(String(64), default="")
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    cost: Mapped[float] = mapped_column(Float, default=0.0)
    ok: Mapped[int] = mapped_column(Integer, default=1)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class Disposition(Base):
    """处置单：由情报报告生成，经人工审批后执行。"""

    __tablename__ = "dispositions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"), index=True)

    action_type: Mapped[str] = mapped_column(String(32), default="observe")
    action_text: Mapped[str] = mapped_column(Text, default="")
    target: Mapped[str] = mapped_column(String(128), default="")
    reason: Mapped[str] = mapped_column(Text, default="")

    priority: Mapped[int] = mapped_column(Integer, default=3)
    risk_level: Mapped[str] = mapped_column(String(16), default="low")

    status: Mapped[str] = mapped_column(String(16), default="pending")
    # pending / approved / rejected / executed / failed

    executable: Mapped[int] = mapped_column(Integer, default=1)   # 0 = 必须人工处理
    result: Mapped[str] = mapped_column(Text, default="")

    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    decided_by: Mapped[str] = mapped_column(String(64), default="")
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AuditLog(Base):
    """审计：谁、何时、对什么、做了什么、结果如何。"""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(Integer, default=0, index=True)
    disposition_id: Mapped[int] = mapped_column(Integer, default=0, index=True)

    actor: Mapped[str] = mapped_column(String(64), default="system")
    action: Mapped[str] = mapped_column(String(64), default="")
    target: Mapped[str] = mapped_column(String(128), default="")
    result: Mapped[str] = mapped_column(String(16), default="success")
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class User(Base):
    """平台用户。"""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), default="")
    role: Mapped[str] = mapped_column(String(16), default="viewer")
    display_name: Mapped[str] = mapped_column(String(64), default="")
    is_active: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class AttackerRun(Base):
    """针对某个攻击者（来源 IP）的 Agent 运行记录。"""

    __tablename__ = "attacker_runs"
    __table_args__ = (
        UniqueConstraint("session_id", "src_ip", "agent", name="uq_attacker_run"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"), index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    agent: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(24), default="idle")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text, default="")
    result: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AppSetting(Base):
    """运行时配置（如 LLM 接口），改完即时生效。"""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)


class AgentDef(Base):
    """可增删的 Agent 定义（内置五 Agent + 自定义 Agent）。"""

    __tablename__ = "agent_defs"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(64), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    kind: Mapped[str] = mapped_column(String(16), default="custom")   # builtin / custom
    prompt: Mapped[str] = mapped_column(Text, default="")
    model: Mapped[str] = mapped_column(String(64), default="fast")
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    sort: Mapped[int] = mapped_column(Integer, default=10)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class McpServer(Base):
    """MCP 服务器配置（Agent 配置页可增删 / 启停）。"""

    __tablename__ = "mcp_servers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), default="")
    transport: Mapped[str] = mapped_column(String(16), default="http")   # http / sse / stdio
    endpoint: Mapped[str] = mapped_column(Text, default="")               # URL 或启动命令
    options: Mapped[str] = mapped_column(Text, default="{}")              # JSON：headers / env / args 等
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class AgentSkill(Base):
    """Agent Skill：作为系统提示词注入指定 Agent 的可复用能力。"""

    __tablename__ = "agent_skills"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    content: Mapped[str] = mapped_column(Text, default="")
    agents: Mapped[str] = mapped_column(Text, default="[]")               # JSON：适用的 Agent key；空数组=全部
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class AgentMcpLink(Base):
    """Agent ↔ MCP 服务器绑定（在新建 Agent 时勾选）。"""

    __tablename__ = "agent_mcp_links"
    __table_args__ = (UniqueConstraint("agent_key", "mcp_id", name="uq_agent_mcp"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_key: Mapped[str] = mapped_column(String(64), index=True)
    mcp_id: Mapped[int] = mapped_column(Integer, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class MainSession(Base):
    """主会话（任务会话）：一个会话保存自己的导入流量、下发命令与结果。"""

    __tablename__ = "main_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(120), default="新会话")
    target: Mapped[str] = mapped_column(Text, default="")   # JSON：已导入的攻击/流量选择
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)


class MainSessionMessage(Base):
    """主会话里的消息（导入、下发命令、Agent 结果）。"""

    __tablename__ = "main_session_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    main_session_id: Mapped[int] = mapped_column(
        ForeignKey("main_sessions.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(16), default="user")   # user / ai / system
    text: Mapped[str] = mapped_column(Text, default="")
    meta: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class MainTask(Base):
    """主会话的一次下发任务（后台执行，可查询进度）。"""

    __tablename__ = "main_tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    main_session_id: Mapped[int] = mapped_column(
        ForeignKey("main_sessions.id", ondelete="CASCADE"), index=True)
    command: Mapped[str] = mapped_column(Text, default="")
    config: Mapped[str] = mapped_column(Text, default="")   # JSON：agents + target（attacker / traffic）
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued / running / done / error
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class MainTaskRun(Base):
    """任务里每个子 Agent 的进度与结果。"""

    __tablename__ = "main_task_runs"
    __table_args__ = (UniqueConstraint("task_id", "agent", name="uq_main_task_run"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[int] = mapped_column(
        ForeignKey("main_tasks.id", ondelete="CASCADE"), index=True)
    agent: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text, default="")
    result: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
