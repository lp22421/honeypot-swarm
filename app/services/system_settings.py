"""
系统级配置（通用配置）：站点名、时区、安全策略、数据保留、通知。

存在 app_settings（key=system），保存即时生效。
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete
from sqlalchemy.orm import Session

from ..models import AppSetting, EventRecord

KEY = "system"

DEFAULTS: dict = {
    "site_name": "蜜罐多Agent协作平台",
    "timezone": "Asia/Shanghai",
    "token_ttl_hours": 12,
    "password_min_length": 8,
    "login_max_failures": 5,
    "login_lock_minutes": 15,
    "data_retention_days": 0,
    "webhook_url": "",
    # ---- 全局运行时开关 ----
    "constraint_inject_builtin": True,
    "constraint_inject_custom": True,
    "traffic_capture": True,
    "experimental_auto_deps": True,
    "web_search_enabled": False,
    "web_search_provider": "duckduckgo",
    "auto_bind_traffic": True,
    "http_proxy": "",
    "python_interpreter": "",
}

_runtime: dict = dict(DEFAULTS)


def defaults() -> dict:
    return dict(DEFAULTS)


def _normalize(cfg: dict) -> dict:
    out = defaults()
    out.update({k: cfg[k] for k in DEFAULTS if k in cfg and cfg[k] is not None})

    out["site_name"] = str(out["site_name"]).strip()[:60] or DEFAULTS["site_name"]
    out["timezone"] = str(out["timezone"]).strip()[:64] or DEFAULTS["timezone"]
    out["webhook_url"] = str(out["webhook_url"]).strip()
    for key in (
        "constraint_inject_builtin", "constraint_inject_custom", "traffic_capture",
        "experimental_auto_deps", "web_search_enabled", "auto_bind_traffic",
    ):
        v = out.get(key)
        if isinstance(v, str):
            out[key] = v.strip().lower() in ("1", "true", "yes", "on")
        else:
            out[key] = bool(v)
    out["web_search_provider"] = str(out.get("web_search_provider") or "duckduckgo").strip()[:32]
    out["http_proxy"] = str(out.get("http_proxy") or "").strip()[:300]
    out["python_interpreter"] = str(out.get("python_interpreter") or "").strip()[:300]
    for key, lo, hi in (
        ("token_ttl_hours", 1, 720),
        ("password_min_length", 6, 64),
        ("login_max_failures", 3, 50),
        ("login_lock_minutes", 1, 1440),
        ("data_retention_days", 0, 3650),
    ):
        try:
            out[key] = max(lo, min(hi, int(out[key])))
        except (TypeError, ValueError):
            out[key] = DEFAULTS[key]
    return out


def load(db: Session) -> dict:
    cfg = defaults()
    row = db.get(AppSetting, KEY)
    if row and row.value:
        try:
            cfg.update(json.loads(row.value))
        except json.JSONDecodeError:
            pass
    return _normalize(cfg)


def apply(db: Session) -> dict:
    """读库 → 写进程内缓存（模块导入时也可直接调用 load）。"""
    global _runtime
    _runtime = load(db)
    return dict(_runtime)


def current() -> dict:
    return dict(_runtime)


def get(key: str):
    return _runtime.get(key, DEFAULTS.get(key))


def save(db: Session, patch: dict) -> dict:
    cfg = load(db)
    for k in DEFAULTS:
        if k in patch and patch[k] is not None:
            cfg[k] = patch[k]
    cfg = _normalize(cfg)
    value = json.dumps(cfg, ensure_ascii=False)
    row = db.get(AppSetting, KEY)
    if row is None:
        db.add(AppSetting(key=KEY, value=value))
    else:
        row.value = value
    db.commit()
    apply(db)
    return cfg


def cleanup_old_events(db: Session, days: int | None = None) -> int:
    days = int(get("data_retention_days") if days is None else days)
    if days <= 0:
        raise ValueError("数据保留天数为 0（不清理），请先设置保留天数")
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    result = db.execute(delete(EventRecord).where(EventRecord.ts < cutoff))
    db.commit()
    return int(result.rowcount or 0)


def send_webhook(url: str, payload: dict, timeout: float = 5.0) -> dict:
    if not (url.startswith("http://") or url.startswith("https://")):
        raise ValueError("Webhook 地址必须以 http:// 或 https:// 开头")
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    proxy = str(get("http_proxy") or "").strip()
    try:
        if proxy:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            cm = opener.open(req, timeout=timeout)
        else:
            cm = urllib.request.urlopen(req, timeout=timeout)
        with cm as resp:
            return {"ok": 200 <= resp.status < 300, "status": resp.status}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[:200]}

