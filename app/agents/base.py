"""Agent 基类：输入 → 输出，不碰数据库、不调其他 Agent。"""
from __future__ import annotations

import json
from dataclasses import dataclass

from sqlalchemy.orm import Session

from ..llm.client import BaseLLM
from ..models import EventRecord


@dataclass
class AgentContext:
    """一次运行的上下文：会话、事件、模型客户端。"""

    session_id: int
    events: list[EventRecord]
    llm: BaseLLM
    db: Session | None = None

    def events_by_stage(self) -> dict[str, list[EventRecord]]:
        out: dict[str, list[EventRecord]] = {}
        for e in self.events:
            out.setdefault(e.stage or "unknown", []).append(e)
        return out

    def dump(self, data: dict | list) -> str:
        return json.dumps(data, ensure_ascii=False, default=str)


class BaseAgent:
    """所有 Agent 的共同接口。"""

    name: str = "base"
    model: str = "fast"

    async def run(self, ctx: AgentContext) -> dict:  # pragma: no cover - 抽象
        raise NotImplementedError
