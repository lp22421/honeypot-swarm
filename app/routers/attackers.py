"""攻击者视角接口：把一次采集会话拆成多个「攻击者」。"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..agents.flowchart import ensure_graph_svg
from ..agents.orchestrator import PIPELINE, latest_results, run_pipeline
from ..core.deps import require_analyst
from ..core.errors import ApiError
from ..db import get_db
from ..models import SessionRecord, User
from ..services import attackers as svc

router = APIRouter(tags=["attackers"])


def _run_out(run) -> dict:
    result = None
    if getattr(run, "result", ""):
        try:
            result = json.loads(run.result)
        except json.JSONDecodeError:
            result = None
    result = ensure_graph_svg(result)
    return {
        "id": run.id, "agent": run.agent, "status": run.status,
        "progress": run.progress, "summary": run.summary, "result": result,
    }


@router.get("/false-positives", summary="疑似误报：正常业务被阶段规则判为攻击")
def false_positives(db: Session = Depends(get_db)):
    from ..services import false_positives as fp
    return fp.find(db)


@router.get("/attackers", summary="所有会话的攻击者（按攻击汇总）")
def all_attackers(db: Session = Depends(get_db)):
    sessions = db.scalars(select(SessionRecord).order_by(SessionRecord.id.asc())).all()
    out: list[dict] = []
    for s in sessions:
        for a in svc.list_attackers(db, s.id):
            out.append({**a, "session_name": s.name})
    out.sort(key=lambda x: (x.get("first_seen") or ""), reverse=True)
    return out


@router.get("/sessions/{session_id}/attackers", summary="按来源 IP 聚合的攻击者列表")
def list_attackers(session_id: int, db: Session = Depends(get_db)):
    if not db.get(SessionRecord, session_id):
        raise ApiError("SESSION_NOT_FOUND", f"会话 {session_id} 不存在", status_code=404)
    return svc.list_attackers(db, session_id)


@router.get("/sessions/{session_id}/attackers/{src_ip}/analysis", summary="该攻击者的五 Agent 结果")
def attacker_analysis(session_id: int, src_ip: str, db: Session = Depends(get_db)):
    return [_run_out(r) for r in latest_results(db, session_id, src_ip)]


@router.post("/sessions/{session_id}/attackers/{src_ip}/analyze", summary="只分析这一个攻击者")
async def analyze_attacker(session_id: int, src_ip: str, payload: dict | None = None,
                           db: Session = Depends(get_db),
                           user: User = Depends(require_analyst)):
    if not db.get(SessionRecord, session_id):
        raise ApiError("SESSION_NOT_FOUND", f"会话 {session_id} 不存在", status_code=404)

    agents = (payload or {}).get("agents") or None
    runs = await run_pipeline(db, session_id, src_ip, agents=agents)
    return {"attacker": src_ip, "pipeline": [r.agent for r in runs],
            "runs": [_run_out(r) for r in runs]}


