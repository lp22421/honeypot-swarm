"""处置与审计接口。"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..core.deps import require_admin, require_analyst
from ..core.errors import ApiError
from ..db import get_db
from ..models import AuditLog, Disposition, User
from ..services import disposition as svc

router = APIRouter(tags=["dispositions"])


class DecisionRequest(BaseModel):
    actor: str = "security-admin"
    reason: str = ""


def _d_out(d: Disposition) -> dict:
    return {
        "id": d.id, "session_id": d.session_id,
        "action_type": d.action_type, "action_text": d.action_text,
        "target": d.target, "reason": d.reason,
        "priority": d.priority, "risk_level": d.risk_level,
        "status": d.status, "executable": bool(d.executable),
        "result": d.result, "decided_by": d.decided_by,
        "created_at": d.created_at.isoformat() if d.created_at else None,
        "decided_at": d.decided_at.isoformat() if d.decided_at else None,
        "executed_at": d.executed_at.isoformat() if d.executed_at else None,
    }


def _a_out(a: AuditLog) -> dict:
    return {
        "id": a.id, "session_id": a.session_id, "disposition_id": a.disposition_id,
        "actor": a.actor, "action": a.action, "target": a.target,
        "result": a.result, "detail": a.detail,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }


@router.post("/sessions/{session_id}/dispositions/generate", summary="从情报报告生成处置单")
def generate(session_id: int, db: Session = Depends(get_db),
             user: User = Depends(require_analyst)):
    try:
        items = svc.generate(db, session_id)
    except ValueError as exc:
        raise ApiError("GENERATE_FAILED", str(exc), status_code=400) from exc
    return [_d_out(d) for d in items]


@router.get("/sessions/{session_id}/dispositions", summary="处置单列表")
def list_dispositions(session_id: int, db: Session = Depends(get_db)):
    return [_d_out(d) for d in svc.list_for_session(db, session_id)]


@router.post("/dispositions/{disposition_id}/approve", summary="审批通过并执行（仅 admin）")
def approve(disposition_id: int, payload: DecisionRequest | None = None,
            db: Session = Depends(get_db), user: User = Depends(require_admin)):
    # actor 一律取登录身份，不接受请求体伪造
    actor = user.username
    try:
        d = svc.approve(db, disposition_id, actor)
    except ValueError as exc:
        raise ApiError("APPROVE_FAILED", str(exc), status_code=400) from exc
    return _d_out(d)


@router.post("/dispositions/{disposition_id}/reject", summary="驳回（analyst 及以上）")
def reject(disposition_id: int, payload: DecisionRequest | None = None,
           db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    actor = user.username
    reason = (payload.reason if payload else "") or ""
    try:
        d = svc.reject(db, disposition_id, actor, reason)
    except ValueError as exc:
        raise ApiError("REJECT_FAILED", str(exc), status_code=400) from exc
    return _d_out(d)


@router.get("/sessions/{session_id}/audit", summary="审计记录")
def audit(session_id: int, limit: int = Query(100, ge=1, le=500),
          db: Session = Depends(get_db)):
    return [_a_out(a) for a in svc.audit_for_session(db, session_id, limit)]

