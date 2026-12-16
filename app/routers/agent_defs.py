"""Agent 定义管理：增删 / 启停 / 自定义 Agent。"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..core.deps import require_admin
from ..core.errors import ApiError
from ..db import get_db
from ..models import AgentDef, AgentMcpLink, AgentSkill, McpServer, User
from ..services import agent_registry as reg

router = APIRouter(tags=["agent-defs"])


class AgentCreate(BaseModel):
    name: str
    description: str = ""
    prompt: str = ""
    model: str = "fast"
    task: str = ""
    key: str | None = None
    skills: list[int] = []
    mcps: list[int] = []


class AgentPatch(BaseModel):
    name: str | None = None
    description: str | None = None
    prompt: str | None = None
    model: str | None = None
    enabled: bool | None = None
    sort: int | None = None


@router.get("/agent-defs", summary="所有 Agent 定义")
def list_agents(db: Session = Depends(get_db)):
    return reg.list_agents(db)


@router.post("/agent-defs", summary="新增自定义 Agent（admin）")
def create_agent(payload: AgentCreate, db: Session = Depends(get_db),
                 user: User = Depends(require_admin)):
    if not payload.name.strip():
        raise ApiError("INVALID_NAME", "Agent 名称不能为空", status_code=400)
    skill_rows: list[AgentSkill] = []
    for sid in payload.skills or []:
        skill = db.get(AgentSkill, sid)
        if skill is None:
            raise ApiError("SKILL_NOT_FOUND", f"Skill {sid} 不存在", status_code=400)
        skill_rows.append(skill)
    mcp_rows: list[McpServer] = []
    for mid in payload.mcps or []:
        mcp = db.get(McpServer, mid)
        if mcp is None:
            raise ApiError("MCP_NOT_FOUND", f"MCP 服务器 {mid} 不存在", status_code=400)
        mcp_rows.append(mcp)
    a = reg.create(db, payload.name, payload.description, payload.prompt,
                   payload.model, payload.task, payload.key)
    if skill_rows:
        # Skill 关联在新建 Agent 时勾选；旧版空 agents 先展开为全部 Agent，避免绑定后意外收窄
        all_keys = [x.key for x in db.scalars(
            select(AgentDef).order_by(AgentDef.sort.asc(), AgentDef.key.asc())
        ).all()]
        for skill in skill_rows:
            try:
                keys = json.loads(skill.agents or "[]")
            except json.JSONDecodeError:
                keys = []
            if not isinstance(keys, list) or not keys:
                keys = list(all_keys)
            if a.key not in keys:
                keys.append(a.key)
            skill.agents = json.dumps(keys, ensure_ascii=False)
    if mcp_rows:
        for mcp in mcp_rows:
            db.add(AgentMcpLink(agent_key=a.key, mcp_id=mcp.id))
    if skill_rows or mcp_rows:
        db.commit()
    return reg.public(a)


@router.patch("/agent-defs/{key}", summary="修改 Agent（启停 / 提示词 / 模型）")
def patch_agent(key: str, payload: AgentPatch, db: Session = Depends(get_db),
                user: User = Depends(require_admin)):
    a = reg.update(db, key, payload.model_dump(exclude_unset=True))
    if a is None:
        raise ApiError("AGENT_NOT_FOUND", f"Agent {key} 不存在", status_code=404)
    return reg.public(a)


@router.post("/agent-defs/restore", summary="恢复内置 Agent（补回被删除的）")
def restore_agents(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    added = reg.restore_builtins(db)
    return {"ok": True, "added": added, "agents": reg.list_agents(db)}


@router.delete("/agent-defs/{key}", summary="删除 Agent（内置也可删）")
def delete_agent(key: str, db: Session = Depends(get_db),
                 user: User = Depends(require_admin)):
    ok = reg.delete(db, key)
    if not ok:
        raise ApiError("AGENT_NOT_FOUND", f"Agent {key} 不存在", status_code=404)
    db.execute(delete(AgentMcpLink).where(AgentMcpLink.agent_key == key))
    db.commit()
    return {"ok": True, "key": key}


