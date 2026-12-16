"""
导入流量数据：接受前端上传的日志文本，写入指定或新建的主会话。

支持两种来源：
  cowrie  —— Cowrie JSON Lines（SSH 蜜罐）
  httpd   —— HTTP 访问日志 JSON Lines（fastjson 演示的格式）
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..collectors import httpd as httpd_collector
from ..collectors.cowrie import ingest_lines
from ..models import EventRecord, SessionRecord

SOURCES = ("cowrie", "httpd")
SOURCE_LABEL = {
    "cowrie": "Cowrie SSH 日志（JSON Lines）",
    "httpd": "HTTP 访问日志（JSON Lines）",
}


def import_traffic(db: Session, content: str, source: str = "cowrie",
                   session_id: int | None = None,
                   session_name: str | None = None) -> dict:
    if source not in SOURCES:
        raise ValueError(f"不支持的日志来源：{source}")

    lines = [ln.strip() for ln in (content or "").splitlines() if ln.strip()]
    if not lines:
        raise ValueError("内容为空")

    # 目标主会话：指定则复用，否则新建
    if session_id is not None:
        session = db.get(SessionRecord, session_id)
        if session is None:
            raise ValueError(f"会话 {session_id} 不存在")
    else:
        name = (session_name or "").strip() or (
            "导入会话 " + datetime.now(timezone.utc).strftime("%m-%d %H:%M"))
        session = SessionRecord(
            name=name, sensor="cowrie" if source == "cowrie" else "导入",
            status="running")
        db.add(session)
        db.commit()
        db.refresh(session)

    if source == "cowrie":
        stats = ingest_lines(db, lines, session_id=session.id, source="cowrie")
    else:
        stats = _ingest_httpd(db, lines, session.id)

    return {
        "session_id": session.id,
        "session_name": session.name,
        "source": source,
        "stats": stats,
    }


def _ingest_httpd(db: Session, lines: list[str], session_id: int) -> dict:
    parsed, bad = [], 0
    for line in lines:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            bad += 1
            continue
        item = httpd_collector.normalize(rec)
        item["session_id"] = session_id
        parsed.append(item)

    keys = [p["dedup_key"] for p in parsed]
    existing = set(
        db.scalars(select(EventRecord.dedup_key).where(EventRecord.dedup_key.in_(keys))).all()
    ) if keys else set()

    inserted = 0
    for p in parsed:
        if p["dedup_key"] in existing:
            continue
        db.add(EventRecord(**p))
        inserted += 1
    db.commit()

    return {"read": len(lines), "parsed": len(parsed), "inserted": inserted,
            "duplicated": len(parsed) - inserted, "bad": bad}
