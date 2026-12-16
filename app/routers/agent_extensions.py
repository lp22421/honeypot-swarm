"""Agent 配置扩展：MCP 服务器与 Skill 的增删 / 启停。"""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..core.deps import require_admin
from ..core.errors import ApiError
from ..db import get_db
from ..models import AgentDef, AgentMcpLink, AgentSkill, McpServer, User

router = APIRouter(tags=["agent-extensions"])
TRANSPORTS = {"http", "sse", "stdio"}


def _parse_list(raw: str) -> list:
    try:
        data = json.loads(raw or "[]")
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else []


def _parse_dict(raw: str) -> dict:
    try:
        data = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _mcp_out(row: McpServer) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "transport": row.transport,
        "endpoint": row.endpoint,
        "options": _parse_dict(row.options),
        "description": row.description,
        "enabled": bool(row.enabled),
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _skill_out(row: AgentSkill) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "description": row.description,
        "content": row.content,
        "agents": _parse_list(row.agents),
        "enabled": bool(row.enabled),
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _transport(value: str) -> str:
    t = (value or "").strip().lower()
    if t not in TRANSPORTS:
        raise ApiError("INVALID_MCP_TRANSPORT",
                       f"MCP 传输方式必须是：{', '.join(sorted(TRANSPORTS))}", status_code=400)
    return t


def _current_agent_keys(db: Session) -> list[str]:
    return [a.key for a in db.scalars(
        select(AgentDef).order_by(AgentDef.sort.asc(), AgentDef.key.asc())
    ).all()]


def _link_mcp_to_all_agents(db: Session, mcp_id: int) -> None:
    """新建 MCP 时默认对当前已有 Agent 生效；之后新建 Agent 只在勾选时绑定。"""
    for key in _current_agent_keys(db):
        db.add(AgentMcpLink(agent_key=key, mcp_id=mcp_id))


def _agent_keys(db: Session, keys: list[str] | None) -> list[str]:
    out: list[str] = []
    for key in keys or []:
        k = str(key).strip()
        if k and k not in out:
            out.append(k)
    if not out:
        return []
    known = {a.key for a in db.scalars(select(AgentDef)).all()}
    unknown = [k for k in out if k not in known]
    if unknown:
        raise ApiError("UNKNOWN_AGENT", f"Agent 不存在：{', '.join(unknown)}", status_code=400)
    return out[:50]


class McpCreate(BaseModel):
    name: str
    transport: str = "http"
    endpoint: str
    options: dict = {}
    description: str = ""
    enabled: bool = True


class McpPatch(BaseModel):
    name: str | None = None
    transport: str | None = None
    endpoint: str | None = None
    options: dict | None = None
    description: str | None = None
    enabled: bool | None = None


class SkillCreate(BaseModel):
    name: str
    description: str = ""
    content: str
    agents: list[str] = []
    enabled: bool = True


class SkillPatch(BaseModel):
    name: str | None = None
    description: str | None = None
    content: str | None = None
    agents: list[str] | None = None
    enabled: bool | None = None


class SkillImport(BaseModel):
    filename: str = "skill.md"
    content: str
    agents: list[str] | None = None
    enabled: bool = True


def _split_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """拆出 Markdown 顶部的 --- frontmatter ---，返回 (元数据, 正文)。"""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text.strip()
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        return {}, text.strip()
    meta: dict[str, str] = {}
    for line in lines[1:end]:
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        key, value = s.split(":", 1)
        meta[key.strip().lower()] = value.strip().strip('"').strip("'")
    body = "\n".join(lines[end + 1:]).strip()
    return meta, body


# ---------------- MCP servers ----------------
@router.get("/mcp-servers", summary="MCP 服务器列表")
def list_mcp(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(McpServer).order_by(McpServer.id.asc())))
    return [_mcp_out(r) for r in rows]


@router.post("/mcp-servers", summary="添加 MCP 服务器（admin）")
def create_mcp(payload: McpCreate, db: Session = Depends(get_db),
               user: User = Depends(require_admin)):
    name = payload.name.strip()
    endpoint = payload.endpoint.strip()
    if not name:
        raise ApiError("INVALID_NAME", "MCP 名称不能为空", status_code=400)
    if not endpoint:
        raise ApiError("INVALID_ENDPOINT", "MCP 端点 URL / 启动命令不能为空", status_code=400)
    row = McpServer(
        name=name[:128],
        transport=_transport(payload.transport),
        endpoint=endpoint[:2000],
        options=json.dumps(payload.options or {}, ensure_ascii=False)[:12000],
        description=(payload.description or "").strip()[:2000],
        enabled=1 if payload.enabled else 0,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    _link_mcp_to_all_agents(db, row.id)
    db.commit()
    return _mcp_out(row)


@router.patch("/mcp-servers/{server_id}", summary="修改 MCP 服务器（admin）")
def patch_mcp(server_id: int, payload: McpPatch, db: Session = Depends(get_db),
              user: User = Depends(require_admin)):
    row = db.get(McpServer, server_id)
    if row is None:
        raise ApiError("MCP_NOT_FOUND", "MCP 服务器不存在", status_code=404)
    patch = payload.model_dump(exclude_unset=True)
    if patch.get("name") is not None:
        name = str(patch["name"]).strip()
        if not name:
            raise ApiError("INVALID_NAME", "MCP 名称不能为空", status_code=400)
        row.name = name[:128]
    if patch.get("transport") is not None:
        row.transport = _transport(patch["transport"])
    if patch.get("endpoint") is not None:
        endpoint = str(patch["endpoint"]).strip()
        if not endpoint:
            raise ApiError("INVALID_ENDPOINT", "MCP 端点 URL / 启动命令不能为空", status_code=400)
        row.endpoint = endpoint[:2000]
    if patch.get("options") is not None:
        row.options = json.dumps(patch["options"] or {}, ensure_ascii=False)[:12000]
    if patch.get("description") is not None:
        row.description = str(patch["description"]).strip()[:2000]
    if patch.get("enabled") is not None:
        row.enabled = 1 if patch["enabled"] else 0
    db.commit()
    db.refresh(row)
    return _mcp_out(row)


@router.delete("/mcp-servers/{server_id}", summary="删除 MCP 服务器（admin）")
def delete_mcp(server_id: int, db: Session = Depends(get_db),
               user: User = Depends(require_admin)):
    row = db.get(McpServer, server_id)
    if row is None:
        raise ApiError("MCP_NOT_FOUND", "MCP 服务器不存在", status_code=404)
    db.execute(delete(AgentMcpLink).where(AgentMcpLink.mcp_id == server_id))
    db.delete(row)
    db.commit()
    return {"ok": True, "id": server_id}


# ---------------- Skills ----------------
@router.get("/skills", summary="Skill 列表")
def list_skills(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(AgentSkill).order_by(AgentSkill.id.asc())))
    return [_skill_out(r) for r in rows]


@router.post("/skills/import-markdown", summary="从 Markdown 文件导入 Skill（admin）")
def import_skill_markdown(payload: SkillImport, db: Session = Depends(get_db),
                          user: User = Depends(require_admin)):
    suffix = Path(payload.filename or "").suffix.lower()
    if suffix not in ("", ".md", ".markdown"):
        raise ApiError("INVALID_FILE", "仅支持导入 .md / .markdown 文件", status_code=400)
    if len(payload.content or "") > 300_000:
        raise ApiError("CONTENT_TOO_LARGE", "Markdown 文件过大（上限 300KB）", status_code=400)

    meta, body = _split_frontmatter(payload.content or "")
    content = body.strip()
    if not content:
        raise ApiError("INVALID_CONTENT", "Markdown 正文为空，无法导入", status_code=400)
    if len(content) > 12000:
        raise ApiError("SKILL_TOO_LONG", "Skill 内容不能超过 12000 字符", status_code=400)

    name = (meta.get("name") or meta.get("title") or "").strip()
    if not name:
        name = Path(payload.filename or "skill").stem.strip()
    name = name[:128] or "未命名 Skill"
    description = (meta.get("description") or meta.get("desc") or "").strip()[:2000]

    if payload.agents:
        agents = payload.agents
    else:
        agents = _current_agent_keys(db)

    row = AgentSkill(
        name=name,
        description=description,
        content=content,
        agents=json.dumps(_agent_keys(db, agents), ensure_ascii=False),
        enabled=1 if payload.enabled else 0,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return _skill_out(row)


@router.post("/skills", summary="添加 Skill（admin）")
def create_skill(payload: SkillCreate, db: Session = Depends(get_db),
                 user: User = Depends(require_admin)):
    name = payload.name.strip()
    content = payload.content.strip()
    if not name:
        raise ApiError("INVALID_NAME", "Skill 名称不能为空", status_code=400)
    if not content:
        raise ApiError("INVALID_CONTENT", "Skill 内容不能为空", status_code=400)
    if len(content) > 12000:
        raise ApiError("SKILL_TOO_LONG", "Skill 内容不能超过 12000 字符", status_code=400)
    agents = payload.agents if payload.agents else _current_agent_keys(db)
    row = AgentSkill(
        name=name[:128],
        description=(payload.description or "").strip()[:2000],
        content=content,
        agents=json.dumps(_agent_keys(db, agents), ensure_ascii=False),
        enabled=1 if payload.enabled else 0,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return _skill_out(row)


@router.patch("/skills/{skill_id}", summary="修改 Skill（admin）")
def patch_skill(skill_id: int, payload: SkillPatch, db: Session = Depends(get_db),
                user: User = Depends(require_admin)):
    row = db.get(AgentSkill, skill_id)
    if row is None:
        raise ApiError("SKILL_NOT_FOUND", "Skill 不存在", status_code=404)
    patch = payload.model_dump(exclude_unset=True)
    if patch.get("name") is not None:
        name = str(patch["name"]).strip()
        if not name:
            raise ApiError("INVALID_NAME", "Skill 名称不能为空", status_code=400)
        row.name = name[:128]
    if patch.get("description") is not None:
        row.description = str(patch["description"]).strip()[:2000]
    if patch.get("content") is not None:
        content = str(patch["content"]).strip()
        if not content:
            raise ApiError("INVALID_CONTENT", "Skill 内容不能为空", status_code=400)
        if len(content) > 12000:
            raise ApiError("SKILL_TOO_LONG", "Skill 内容不能超过 12000 字符", status_code=400)
        row.content = content
    if patch.get("agents") is not None:
        row.agents = json.dumps(_agent_keys(db, patch["agents"]), ensure_ascii=False)
    if patch.get("enabled") is not None:
        row.enabled = 1 if patch["enabled"] else 0
    db.commit()
    db.refresh(row)
    return _skill_out(row)


@router.delete("/skills/{skill_id}", summary="删除 Skill（admin）")
def delete_skill(skill_id: int, db: Session = Depends(get_db),
                 user: User = Depends(require_admin)):
    row = db.get(AgentSkill, skill_id)
    if row is None:
        raise ApiError("SKILL_NOT_FOUND", "Skill 不存在", status_code=404)
    db.delete(row)
    db.commit()
    return {"ok": True, "id": skill_id}

