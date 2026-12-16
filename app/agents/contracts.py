"""Agent 之间的消息契约（强类型，禁止自然语言透传）。"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Evidence(BaseModel):
    """证据：结论必须指回具体事件。"""

    event_id: int
    note: str = ""
    command: str = ""
    severity: int = 0


class Finding(BaseModel):
    """一条发现。"""

    stage: str
    title: str
    detail: str
    severity: int = 0
    evidence: list[Evidence] = Field(default_factory=list)


class Observation(BaseModel):
    """观测 Agent 的输出：把原始事件整理成“结构化事实”。"""

    agent: Literal["observer"] = "observer"
    session_id: int
    stage_path: list[str] = Field(default_factory=list)
    stage_counts: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    narrative: str = ""
    confidence: float = 0.0
    provider: str = "fake"
    tokens: int = 0
    generated_at: datetime = Field(default_factory=_now)


class Profile(BaseModel):
    """画像 Agent 的输出：这是谁、想干什么、下一步做什么。"""

    agent: Literal["profiler"] = "profiler"
    session_id: int

    intent: str = "unknown"                  # credential_harvest / data_theft / ...
    intent_label: str = "未判定"
    skill_level: str = "unknown"             # low / mid / high
    attacker_type: str = "unknown"           # scripted / human / apt / unknown
    attacker_type_label: str = "未判定"
    predicted_next: list[str] = Field(default_factory=list)

    confidence: float = 0.0
    signals: dict[str, float | str] = Field(default_factory=dict)
    narrative: str = ""
    evidence: list[Evidence] = Field(default_factory=list)

    provider: str = "fake"
    tokens: int = 0
    generated_at: datetime = Field(default_factory=_now)


class CriticIssue(BaseModel):
    """校验发现的一条问题。"""

    code: str                                   # INTENT_UNSUPPORTED / OVERCLAIM / ...
    level: Literal["info", "warn", "critical"] = "warn"
    message: str
    evidence_ids: list[int] = Field(default_factory=list)


class Verdict(BaseModel):
    """校验 Agent 的输出：对上游结论的质疑与修正。"""

    agent: Literal["critic"] = "critic"
    session_id: int

    verdict: Literal["pass", "warn", "reject"] = "pass"
    issues: list[CriticIssue] = Field(default_factory=list)

    original_confidence: float = 0.0
    adjusted_confidence: float = 0.0

    narrative: str = ""
    provider: str = "fake"
    tokens: int = 0
    generated_at: datetime = Field(default_factory=_now)


class IOC(BaseModel):
    """一条可落地的威胁指标。"""

    type: Literal["ip", "url", "username", "file", "hash"] = "ip"
    value: str
    note: str = ""


class TTP(BaseModel):
    """ATT&CK 技术点。"""

    id: str
    name: str
    stage: str


class DefenseAction(BaseModel):
    """处置建议（按优先级排序）。"""

    priority: int = 1
    action: str
    reason: str = ""


class IntelReport(BaseModel):
    """情报 Agent 的输出：会话收尾时交付的那份报告。"""

    agent: Literal["intel"] = "intel"
    session_id: int

    risk_level: Literal["high", "medium", "low", "review"] = "low"
    risk_label: str = "低"

    summary: str = ""
    attacker: dict = Field(default_factory=dict)
    iocs: list[IOC] = Field(default_factory=list)
    ttps: list[TTP] = Field(default_factory=list)
    actions: list[DefenseAction] = Field(default_factory=list)

    confidence: float = 0.0
    narrative: str = ""
    provider: str = "fake"
    tokens: int = 0
    generated_at: datetime = Field(default_factory=_now)


class BaitSpec(BaseModel):
    """一条诱饵规格。"""

    name: str
    kind: Literal["credential", "config", "data", "network", "document", "canary"] = "document"
    path: str
    content_preview: str = ""
    purpose: str = ""
    priority: int = 3
    risk_note: str = ""


class BaitPlan(BaseModel):
    """布景 Agent 的输出：给攻击者准备什么。"""

    agent: Literal["designer"] = "designer"
    session_id: int

    strategy: str = ""
    baits: list[BaitSpec] = Field(default_factory=list)
    deployable: bool = False          # 当前未接入蜜罐文件系统，仅输出规格
    notes: list[str] = Field(default_factory=list)
    confidence: float = 0.0
    narrative: str = ""
    provider: str = "fake"
    tokens: int = 0
    generated_at: datetime = Field(default_factory=_now)


class GraphNode(BaseModel):
    """攻击链图中的一个节点。"""

    id: str
    kind: Literal["source", "stage", "intent"] = "stage"
    stage: str = ""
    label: str
    intent: str = ""
    severity: int = 0
    summary: str = ""
    commands: list[str] = Field(default_factory=list)


class GraphEdge(BaseModel):
    """节点之间的链路。"""

    source: str
    target: str
    label: str = ""


class AttackGraph(BaseModel):
    """最终攻击链式意图绘图 Agent 的输出。"""

    agent: Literal["designer"] = "designer"
    session_id: int
    title: str = "攻击链意图图"
    source_ip: str = ""
    intent: str = "unknown"
    intent_label: str = "未判定"
    risk_level: str = "low"
    risk_label: str = "低"
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    svg: str = ""
    narrative: str = ""
    confidence: float = 0.0
    provider: str = "rules"
    tokens: int = 0
    generated_at: datetime = Field(default_factory=_now)


class AgentRunOut(BaseModel):
    """给前端的运行记录。"""

    id: int
    agent: str
    status: str
    progress: int
    summary: str
    result: dict | None = None

