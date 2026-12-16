"""Agent 运行与结果接口。"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..agents.flowchart import ensure_graph_svg
from ..agents.orchestrator import AGENTS, PIPELINE, latest_results, run_agent, run_pipeline
from ..core.deps import require_analyst
from ..core.errors import ApiError
from ..db import get_db
from ..models import AgentRun, SessionRecord, User

router = APIRouter(prefix="/sessions", tags=["agents"])


class AnalyzeRequest(BaseModel):
    agent: str = "all"   # all = 按依赖顺序跑完整流水线
    agents: list[str] | None = None   # 指定这次调用哪些 Agent（为空则用启用的全部）


def _to_out(run: AgentRun) -> dict:
    result = None
    if run.result:
        try:
            result = json.loads(run.result)
        except json.JSONDecodeError:
            result = None
    result = ensure_graph_svg(result)
    return {
        "id": run.id,
        "agent": run.agent,
        "status": run.status,
        "progress": run.progress,
        "summary": run.summary,
        "result": result,
    }


@router.post("/{session_id}/analyze", summary="运行一个 Agent（当前支持 observer）")
async def analyze(session_id: int, payload: AnalyzeRequest | None = None,
                  db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    if not db.get(SessionRecord, session_id):
        raise ApiError("SESSION_NOT_FOUND", f"会话 {session_id} 不存在", status_code=404)

    agent_name = (payload.agent if payload else "all") or "all"

    if agent_name == "all":
        runs = await run_pipeline(db, session_id, agents=payload.agents if payload else None)
        return {"runs": [_to_out(r) for r in runs],
                "pipeline": [r.agent for r in runs]}

    if agent_name not in AGENTS:
        raise ApiError(
            "AGENT_NOT_AVAILABLE",
            f"Agent「{agent_name}」尚未实现，当前可用：{', '.join(AGENTS)}",
            status_code=400,
        )

    run = await run_agent(db, session_id, agent_name)
    return _to_out(run)


@router.get("/{session_id}/analysis", summary="各 Agent 的最新结果")
def analysis(session_id: int, db: Session = Depends(get_db)):
    if not db.get(SessionRecord, session_id):
        raise ApiError("SESSION_NOT_FOUND", f"会话 {session_id} 不存在", status_code=404)
    return [_to_out(r) for r in latest_results(db, session_id)]


@router.get("/{session_id}/llm-usage", summary="模型调用记账")
def llm_usage(session_id: int, db: Session = Depends(get_db)):
    from sqlalchemy import func, select

    from ..models import LLMCall

    rows = db.execute(
        select(
            func.count(LLMCall.id),
            func.coalesce(func.sum(LLMCall.prompt_tokens), 0),
            func.coalesce(func.sum(LLMCall.completion_tokens), 0),
            func.coalesce(func.avg(LLMCall.latency_ms), 0),
        ).where(LLMCall.session_id == session_id)
    ).one()
    return {
        "calls": rows[0],
        "prompt_tokens": rows[1],
        "completion_tokens": rows[2],
        "avg_latency_ms": round(float(rows[3]), 1),
    }




