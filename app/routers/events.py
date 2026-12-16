"""事件查询接口（支持按阶段/严重度/类型/来源筛选）。"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..core.errors import ApiError
from ..db import get_db
from ..models import EventRecord
from ..schemas import EventDetailOut, EventOut, SessionStatsOut
from ..services.attackers import attack_condition

router = APIRouter(prefix="/events", tags=["events"])


def _naive_utc(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


@router.get("", response_model=list[EventOut], summary="事件列表（可筛选）")
def list_events(
    session_id: int | None = Query(None, description="按会话过滤"),
    stage: str | None = Query(None, description="攻击阶段，如 credential_access"),
    event_type: str | None = Query(None, description="事件类型，如 command / auth_success"),
    severity_min: int | None = Query(None, ge=0, le=100, description="最低严重度"),
    src_ip: str | None = Query(None, description="来源 IP"),
    src_ips: str | None = Query(None, description="多个来源 IP（逗号分隔）"),
    start: datetime | None = Query(None, description="开始时间（含）"),
    end: datetime | None = Query(None, description="结束时间（含）"),
    classification: str | None = Query(None, description="attack / normal"),
    q: str | None = Query(None, description="关键字（命令内容）"),
    limit: int = Query(200, ge=1, le=2000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    stmt = select(EventRecord)
    if session_id is not None:
        stmt = stmt.where(EventRecord.session_id == session_id)
    if stage:
        stmt = stmt.where(EventRecord.stage == stage)
    if event_type:
        stmt = stmt.where(EventRecord.event_type == event_type)
    if severity_min is not None:
        stmt = stmt.where(EventRecord.severity >= severity_min)
    if src_ip:
        stmt = stmt.where(EventRecord.src_ip == src_ip)
    if src_ips:
        ips = [s.strip() for s in src_ips.split(",") if s.strip()]
        if ips:
            stmt = stmt.where(EventRecord.src_ip.in_(ips))
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(EventRecord.command.like(like), EventRecord.raw.like(like)))
    if start is not None:
        stmt = stmt.where(EventRecord.ts >= _naive_utc(start))
    if end is not None:
        stmt = stmt.where(EventRecord.ts <= _naive_utc(end))
    if classification in ("attack", "normal"):
        cond = attack_condition()
        stmt = stmt.where(cond if classification == "attack" else ~cond)

    stmt = stmt.order_by(EventRecord.ts.asc(), EventRecord.id.asc()).offset(offset).limit(limit)
    return list(db.scalars(stmt))


@router.get("/stages", summary="阶段分布统计")
def stage_distribution(
    session_id: int | None = Query(None),
    db: Session = Depends(get_db),
):
    stmt = select(EventRecord.stage, func.count()).group_by(EventRecord.stage)
    if session_id is not None:
        stmt = stmt.where(EventRecord.session_id == session_id)
    rows = db.execute(stmt).all()
    return {stage or "unknown": cnt for stage, cnt in rows}


@router.get("/{event_id}", response_model=EventDetailOut, summary="事件详情（含原始日志）")
def get_event(event_id: int, db: Session = Depends(get_db)):
    ev = db.get(EventRecord, event_id)
    if not ev:
        raise ApiError("EVENT_NOT_FOUND", f"事件 {event_id} 不存在", status_code=404)
    return ev

