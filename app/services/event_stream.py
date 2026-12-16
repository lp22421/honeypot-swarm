"""
事件流（SSE）

实现选择：数据库轮询，而不是 Redis 发布订阅。
理由：
  · 采集器是独立进程（CLI），跨进程 pub/sub 要引入 Redis；
  · 演示与开发阶段，2 秒轮询完全够用，且零额外依赖；
  · 将来要升级，把 fetch_events_after 换成队列消费即可，接口不变。
"""
from __future__ import annotations

import json
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import EventRecord


def fetch_events_after(db: Session, session_id: int, last_id: int, limit: int = 50) -> list[EventRecord]:
    """取 id 大于 last_id 的新事件（按 id 升序）。"""
    stmt = (
        select(EventRecord)
        .where(EventRecord.session_id == session_id, EventRecord.id > last_id)
        .order_by(EventRecord.id.asc())
        .limit(limit)
    )
    return list(db.scalars(stmt))


def to_payload(e: EventRecord) -> dict:
    """转成前端要的轻量结构。"""
    return {
        "id": e.id,
        "session_id": e.session_id,
        "eventid": e.eventid,
        "event_type": e.event_type,
        "stage": e.stage,
        "severity": e.severity,
        "src_ip": e.src_ip,
        "username": e.username,
        "command": e.command,
        "ts": e.ts.isoformat() if isinstance(e.ts, datetime) else str(e.ts),
    }


def sse_message(event_name: str, data: dict | str) -> str:
    """构造一条 SSE 帧。"""
    body = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
    return f"event: {event_name}\ndata: {body}\n\n"


def sse_comment(text: str = "ping") -> str:
    """SSE 注释行，用作心跳（客户端会忽略，但能保活连接）。"""
    return f": {text}\n\n"
