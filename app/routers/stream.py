"""SSE 实时推送。"""
from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from ..core.errors import ApiError
from ..db import SessionLocal, get_db
from ..models import SessionRecord
from ..services.event_stream import fetch_events_after, sse_comment, sse_message, to_payload

logger = logging.getLogger("app.stream")

router = APIRouter(tags=["stream"])

POLL_INTERVAL = 1.5      # 秒
HEARTBEAT_EVERY = 10     # 每 N 轮发一次心跳


@router.get("/sessions/{session_id}/stream", summary="事件实时流（SSE）")
async def stream(
    session_id: int,
    request: Request,
    last_id: int = Query(0, ge=0, description="从哪个事件 id 之后开始推"),
    db: Session = Depends(get_db),
):
    if not db.get(SessionRecord, session_id):
        raise ApiError("SESSION_NOT_FOUND", f"会话 {session_id} 不存在", status_code=404)

    async def gen():
        cursor = last_id
        rounds = 0
        # 首帧：告诉客户端连接成功
        yield sse_message("ready", {"session_id": session_id, "from_id": cursor})

        try:
            while True:
                if await request.is_disconnected():
                    break

                # 同步查询放到线程里，避免阻塞事件循环
                rows = await asyncio.to_thread(
                    _query, session_id, cursor
                )
                for e in rows:
                    cursor = max(cursor, e["id"])
                    yield sse_message("event", e)

                rounds += 1
                if rounds % HEARTBEAT_EVERY == 0:
                    yield sse_comment("ping")

                await asyncio.sleep(POLL_INTERVAL)
        except asyncio.CancelledError:
            logger.info("SSE 客户端断开 session=%s cursor=%s", session_id, cursor)
            raise

    def _query(sid: int, after: int):
        with SessionLocal() as s:
            return [to_payload(e) for e in fetch_events_after(s, sid, after)]

    headers = {
        "Cache-Control": "no-cache",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",   # 让 Nginx 不要缓冲
    }
    return StreamingResponse(gen(), media_type="text/event-stream", headers=headers)
