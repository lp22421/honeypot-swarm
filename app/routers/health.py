"""健康检查 / 联调探针。"""
from __future__ import annotations

import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import db as db_module
from ..config import settings
from ..db import get_db
from ..schemas import HealthOut

router = APIRouter(tags=["health"])

_STARTED_AT = time.time()


@router.get("/health", response_model=HealthOut, summary="健康检查")
def health(request: Request, db: Session = Depends(get_db)) -> HealthOut:
    """返回服务与数据库状态，前端用它点亮「已连接」指示灯。"""
    db_state = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        db_state = f"error: {exc}"

    return HealthOut(
        status="ok" if db_state == "ok" else "degraded",
        app=settings.app_name,
        version=settings.version,
        database=db_state,
        server_time=datetime.now(timezone.utc),
        uptime_seconds=round(time.time() - _STARTED_AT, 2),
        request_id=getattr(request.state, "request_id", ""),
    )

