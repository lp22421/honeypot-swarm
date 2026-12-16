"""系统配置接口：通用设置、数据清理、Webhook 测试、站点公开信息。"""
from __future__ import annotations

import platform
import subprocess

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..config import settings
from ..core.deps import require_admin
from ..core.errors import ApiError
from ..db import get_db
from ..models import User
from ..services import system_settings as svc

router = APIRouter(tags=["system"])
site_router = APIRouter(tags=["site"])


class SystemPatch(BaseModel):
    site_name: str | None = None
    timezone: str | None = None
    token_ttl_hours: int | None = None
    password_min_length: int | None = None
    login_max_failures: int | None = None
    login_lock_minutes: int | None = None
    data_retention_days: int | None = None
    webhook_url: str | None = None
    constraint_inject_builtin: bool | None = None
    constraint_inject_custom: bool | None = None
    traffic_capture: bool | None = None
    experimental_auto_deps: bool | None = None
    web_search_enabled: bool | None = None
    web_search_provider: str | None = None
    auto_bind_traffic: bool | None = None
    http_proxy: str | None = None
    python_interpreter: str | None = None


def _info(db: Session) -> dict:
    return {
        "version": settings.version,
        "database": "SQLite" if settings.database_url.startswith("sqlite") else "PostgreSQL",
        "api_docs": "/docs",
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
    }


@router.get("/settings/system", summary="读取系统配置")
def get_system(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    return {"settings": svc.load(db), "defaults": svc.defaults(), "info": _info(db)}


@router.put("/settings/system", summary="保存系统配置")
def put_system(payload: SystemPatch, db: Session = Depends(get_db),
               user: User = Depends(require_admin)):
    patch = payload.model_dump(exclude_unset=True)
    url = (patch.get("webhook_url") or "").strip()
    if url and not (url.startswith("http://") or url.startswith("https://")):
        raise ApiError("INVALID_WEBHOOK", "Webhook 地址必须以 http:// 或 https:// 开头", status_code=400)
    cfg = svc.save(db, patch)
    return {"settings": cfg, "info": _info(db)}


@router.post("/settings/system/cleanup", summary="按保留天数清理过期事件")
def cleanup(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    try:
        deleted = svc.cleanup_old_events(db)
    except ValueError as exc:
        raise ApiError("CLEANUP_FAILED", str(exc), status_code=400) from exc
    return {"ok": True, "deleted": deleted, "retention_days": svc.get("data_retention_days")}


@router.post("/settings/system/test-webhook", summary="发送测试 Webhook")
def test_webhook(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    cfg = svc.load(db)
    url = cfg.get("webhook_url") or ""
    if not url:
        raise ApiError("NO_WEBHOOK", "请先填写并保存 Webhook 地址", status_code=400)
    res = svc.send_webhook(url, {
        "event": "test",
        "text": "这是一条来自蜜罐多Agent协作平台的测试通知",
        "version": settings.version,
    })
    return res


@site_router.get("/site", summary="站点公开信息（登录页也使用）")
def site_info(db: Session = Depends(get_db)):
    cfg = svc.load(db)
    return {
        "site_name": cfg["site_name"],
        "timezone": cfg["timezone"],
        "version": settings.version,
    }

@router.post("/settings/system/test-python", summary="检测自定义脚本 Python 解释器")
def test_python(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    cfg = svc.load(db)
    exe = (cfg.get("python_interpreter") or "").strip() or "python3"
    try:
        r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=5)
        out = (r.stdout or r.stderr or "").strip()[:200]
        return {"ok": r.returncode == 0, "path": exe, "output": out}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "path": exe, "output": str(exc)[:200]}

