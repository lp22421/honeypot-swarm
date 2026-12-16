"""Skill 加载：启用且适用当前 Agent 的 Skill 拼成系统提示词。"""
from __future__ import annotations

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AgentSkill


def _applies(row: AgentSkill, agent_name: str) -> bool:
    try:
        keys = json.loads(row.agents or "[]")
    except json.JSONDecodeError:
        keys = []
    if not isinstance(keys, list) or not keys:
        return True
    return agent_name in keys


def skills_for_agent(db: Session, agent_name: str) -> list[AgentSkill]:
    rows = list(db.scalars(
        select(AgentSkill).where(AgentSkill.enabled == 1).order_by(AgentSkill.id.asc())
    ))
    return [r for r in rows if (r.content or "").strip() and _applies(r, agent_name)]


def skill_names_for_agent(db: Session, agent_name: str) -> list[str]:
    return [r.name for r in skills_for_agent(db, agent_name)]


def skill_prompt(db: Session, agent_name: str) -> str:
    parts: list[str] = []
    for row in skills_for_agent(db, agent_name):
        parts.append(f"【Skill：{row.name}】\n{row.content.strip()}")
    return "\n\n".join(parts)
