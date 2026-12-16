"""会话与事件接口。"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..core.errors import ApiError
from ..db import get_db
from ..models import AgentRun, EventRecord, SessionRecord
from ..schemas import AgentStatusOut, EventOut, SessionCreate, SessionOut, SessionStatsOut

router = APIRouter(prefix="/sessions", tags=["sessions"])

AGENTS = ["observer", "profiler", "designer"]


def _get_or_404(db: Session, session_id: int) -> SessionRecord:
    session = db.get(SessionRecord, session_id)
    if not session:
        raise ApiError("SESSION_NOT_FOUND", f"会话 {session_id} 不存在", status_code=404)
    return session


@router.get("", response_model=list[SessionOut], summary="会话列表")
def list_sessions(limit: int = Query(20, ge=1, le=200), db: Session = Depends(get_db)):
    stmt = select(SessionRecord).order_by(SessionRecord.id.desc()).limit(limit)
    return list(db.scalars(stmt))


@router.post("", response_model=SessionOut, status_code=201, summary="新建会话")
def create_session(payload: SessionCreate, db: Session = Depends(get_db)):
    """新建一次诱捕会话，并初始化三个内置 Agent 的空状态。"""
    session = SessionRecord(name=payload.name, sensor=payload.sensor, status="running")
    db.add(session)
    db.flush()

    for agent in AGENTS:
        db.add(AgentRun(session_id=session.id, agent=agent, status="idle", progress=0, summary="待命"))

    db.commit()
    db.refresh(session)
    return session


@router.get("/{session_id}", response_model=SessionOut, summary="会话详情")
def get_session(session_id: int, db: Session = Depends(get_db)):
    return _get_or_404(db, session_id)


@router.get("/{session_id}/agents", response_model=list[AgentStatusOut], summary="Agent 状态")
def get_agents(session_id: int, db: Session = Depends(get_db)):
    _get_or_404(db, session_id)
    stmt = (select(AgentRun)
            .where(AgentRun.session_id == session_id,
                   AgentRun.agent.notin_(("critic", "intel")))
            .order_by(AgentRun.id))
    return list(db.scalars(stmt))


@router.get("/{session_id}/events", response_model=list[EventOut], summary="会话事件")
def get_events(
    session_id: int,
    stage: str | None = Query(None),
    severity_min: int | None = Query(None, ge=0, le=100),
    limit: int = Query(100, ge=1, le=2000),
    db: Session = Depends(get_db),
):
    _get_or_404(db, session_id)
    stmt = select(EventRecord).where(EventRecord.session_id == session_id)
    if stage:
        stmt = stmt.where(EventRecord.stage == stage)
    if severity_min is not None:
        stmt = stmt.where(EventRecord.severity >= severity_min)
    stmt = stmt.order_by(EventRecord.ts.asc(), EventRecord.id.asc()).limit(limit)
    return list(db.scalars(stmt))


@router.get("/{session_id}/stats", response_model=SessionStatsOut, summary="会话统计")
def get_stats(session_id: int, db: Session = Depends(get_db)):
    """概览卡用：事件总数、命令数、登录成功数、最高严重度、阶段分布。"""
    _get_or_404(db, session_id)

    base = select(func.count()).select_from(EventRecord).where(EventRecord.session_id == session_id)
    total = db.scalar(base) or 0
    commands = db.scalar(
        select(func.count()).select_from(EventRecord)
        .where(EventRecord.session_id == session_id, EventRecord.event_type.in_(
            ("command", "http_request", "exploit_attempt", "webshell_access", "command_exec")))
    ) or 0
    logins = db.scalar(
        select(func.count()).select_from(EventRecord)
        .where(EventRecord.session_id == session_id, EventRecord.event_type == "auth_success")
    ) or 0
    max_sev = db.scalar(
        select(func.max(EventRecord.severity)).where(EventRecord.session_id == session_id)
    ) or 0
    rows = db.execute(
        select(EventRecord.stage, func.count())
        .where(EventRecord.session_id == session_id)
        .group_by(EventRecord.stage)
    ).all()

    return SessionStatsOut(
        events=total, commands=commands, logins=logins,
        max_severity=int(max_sev), stages={s or "unknown": c for s, c in rows},
    )


