"""流量数据导入接口：上传日志文本 → 新建/复用主会话 → 事件入库。"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..core.deps import require_analyst
from ..core.errors import ApiError
from ..db import get_db
from ..models import User
from ..services import import_traffic as svc

router = APIRouter(tags=["import"])


class ImportRequest(BaseModel):
    source: str = "cowrie"                 # cowrie / httpd
    content: str                          # 日志文本（JSON Lines）
    session_id: int | None = None         # 不传则新建主会话
    session_name: str | None = None


@router.post("/import/traffic", summary="导入流量数据（analyst 及以上）")
def import_traffic(payload: ImportRequest, db: Session = Depends(get_db),
                   user: User = Depends(require_analyst)):
    from ..services import system_settings
    if not system_settings.get("traffic_capture"):
        raise ApiError("TRAFFIC_CAPTURE_OFF", "流量捕获已关闭，请先在「设置 → 通用设置」中开启", status_code=403)
    try:
        return svc.import_traffic(db, payload.content, payload.source,
                                  payload.session_id, payload.session_name)
    except ValueError as exc:
        raise ApiError("IMPORT_FAILED", str(exc), status_code=400) from exc
