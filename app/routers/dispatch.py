"""主会话 → 分支 Agent 下发工作命令。

前端在主会话（已从全日志分析导入攻击记录）里调用：
  POST /api/dispatch
  {session_id, src_ip, agents: [...], command: "..."}
后端按顺序运行指定 Agent，把命令追加到模型提示中，并返回每个 Agent 的结果。
"""
from __future__ import annotations

import json
from datetime import datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..agents.orchestrator import run_pipeline, run_selection
from ..core.deps import require_analyst
from ..core.errors import ApiError
from ..db import get_db
from ..models import SessionRecord, User
from ..services import agent_registry

router = APIRouter(tags=["dispatch"])


class DispatchRequest(BaseModel):
    session_id: int
    src_ip: str | None = None
    agents: list[str] | None = None
    command: str = ""


def _run_out(run) -> dict:
    result = None
    if run.result:
        try:
            result = json.loads(run.result)
        except json.JSONDecodeError:
            result = None
    return {
        "id": run.id,
        "agent": run.agent,
        "status": run.status,
        "progress": run.progress,
        "summary": run.summary,
        "result": result,
    }


@router.post("/dispatch", summary="主会话给分支 Agent 下发工作命令")
async def dispatch(payload: DispatchRequest, db: Session = Depends(get_db),
                   user: User = Depends(require_analyst)):
    if db.get(SessionRecord, payload.session_id) is None:
        raise ApiError("SESSION_NOT_FOUND", f"会话 {payload.session_id} 不存在", status_code=404)

    selected = [a for a in (payload.agents or []) if a]
    if not selected:
        selected = agent_registry.enabled_keys(db)
    if not selected:
        raise ApiError("NO_AGENT", "没有可用的 Agent", status_code=400)

    command = (payload.command or "").strip() or None
    runs = await run_pipeline(db, payload.session_id, payload.src_ip or None,
                              agents=selected, instruction=command, break_on_error=False)
    return {
        "session_id": payload.session_id,
        "src_ip": payload.src_ip or None,
        "command": command,
        "agents": [r.agent for r in runs],
        "runs": [_run_out(r) for r in runs],
    }

class TrafficDispatchRequest(BaseModel):
    """对「全流量」里按时间 / IP / 会话选出的流量下发分析。"""

    agents: list[str] | None = None
    command: str = ""
    session_id: int | None = None
    src_ips: list[str] | None = None
    event_ids: list[int] | None = None
    start: datetime | None = None
    end: datetime | None = None


@router.post("/dispatch/traffic", summary="给分支 Agent 下发「选中流量」分析任务")
async def dispatch_traffic(payload: TrafficDispatchRequest, db: Session = Depends(get_db),
                           user: User = Depends(require_analyst)):
    from ..services import system_settings
    if not system_settings.get("traffic_capture"):
        raise ApiError("TRAFFIC_CAPTURE_OFF", "流量捕获已关闭，请先在「设置 → 通用设置」中开启", status_code=403)
    if payload.session_id is not None and db.get(SessionRecord, payload.session_id) is None:
        raise ApiError("SESSION_NOT_FOUND", f"会话 {payload.session_id} 不存在", status_code=404)

    command = (payload.command or "").strip() or None
    result = await run_selection(
        db, agents=payload.agents, session_id=payload.session_id,
        src_ips=payload.src_ips, event_ids=payload.event_ids,
        start=payload.start, end=payload.end, instruction=command,
    )
    if result["events"] == 0:
        raise ApiError("NO_TRAFFIC", "没有匹配的流量，请调整时间 / IP / 会话条件", status_code=400)

    return {
        **result,
        "session_id": payload.session_id,
        "src_ips": payload.src_ips or [],
        "start": payload.start.isoformat() if payload.start else None,
        "end": payload.end.isoformat() if payload.end else None,
        "command": command,
    }


