"""
HTTP 访问日志采集器（fastjson 演示用）

输入：JSONL，一行一个请求 {ts, src_ip, method, path, body, ua, status}
输出：归一化事件（含阶段 / 严重度 / 家族标记）

识别规则（fastjson）：
  畸形 JSON       → 探错
  "@type"/autoType → 反序列化尝试
  JdbcRowSetImpl / ldap:// / rmi:// → JNDI 注入
  TemplatesImpl   → 字节码执行
  Inet4Address    → DNSLog 外带
  shell.jsp       → WebShell 访问
  /api/exec       → 命令执行
  cat /etc/passwd → 凭据文件读取
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

from ..models import CollectorState, EventRecord, SessionRecord
from .cowrie import read_new_lines

FASTJSON_MARKERS = (
    "@type", "autotype", "jdbcrowsetimpl", "templatesimpl",
    "inet4address", "dnslog", "ldap://", "rmi://",
)
JNDI_RX = re.compile(r"(ldap|rmi|ldaps)://[^\s\"']+", re.I)


def classify(rec: dict) -> tuple[str, str, str, int]:
    """返回 (eventid, event_type, stage, severity)。"""
    body = (rec.get("body") or "").lower()
    path = (rec.get("path") or "").lower()
    status = int(rec.get("status") or 0)

    if "jdbcrowsetimpl" in body or JNDI_RX.search(body or ""):
        return "http.fastjson.jndi", "exploit_attempt", "execution", 92
    if "templatesimpl" in body:
        return "http.fastjson.templates", "exploit_attempt", "execution", 90
    if "inet4address" in body or "dnslog" in body:
        return "http.fastjson.dnslog", "exploit_attempt", "execution", 86
    if "@type" in body or "autotype" in body:
        return "http.fastjson.autotype", "exploit_attempt", "initial_access", 80
    if "cat%20" in path or "cat " in path or "passwd" in path:
        return "http.cred.read", "command_exec", "credential_access", 85
    if "shell.jsp" in path or "cmd=" in path:
        return "http.webshell", "webshell_access", "execution", 93
    if "/api/exec" in path:
        return "http.exec", "command_exec", "execution", 88
    if status >= 500:
        return "http.error", "http_request", "recon", 30
    if rec.get("method") == "POST":
        return "http.request", "http_request", "recon", 20
    return "http.request", "http_request", "recon", 15


def normalize(rec: dict, sensor: str = "fake-fastjson") -> dict:
    eventid, event_type, stage, severity = classify(rec)
    raw = json.dumps(rec, ensure_ascii=False)
    dedup = hashlib.sha1(raw.encode("utf-8")).hexdigest()
    ts = rec.get("ts") or datetime.now(timezone.utc).isoformat()
    try:
        ts_dt = datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        ts_dt = datetime.now(timezone.utc).replace(tzinfo=None)

    body = rec.get("body") or ""
    command = f"{rec.get('method', '')} {rec.get('path', '')}"
    if body:
        command += " " + body[:200]

    return {
        "source": "httpd",
        "sensor": sensor,
        "session_key": rec.get("src_ip", "") or "unknown",
        "eventid": eventid,
        "event_type": event_type,
        "stage": stage,
        "severity": severity,
        "src_ip": rec.get("src_ip", ""),
        "username": "",
        "command": command,
        "raw": raw,
        "dedup_key": dedup,
        "ts": ts_dt,
    }


def collect_file(path, session_id: int, *, from_start: bool = False, dry_run: bool = False) -> dict:
    """读取 JSONL 文件并入库；沿用 cowrie 的字节偏移与去重。"""
    from ..db import SessionLocal

    stats = {"read": 0, "parsed": 0, "inserted": 0, "duplicated": 0, "bad": 0}
    with SessionLocal() as db:
        from ..services import system_settings
        system_settings.apply(db)
        if not system_settings.get("traffic_capture"):
            return {"read": 0, "parsed": 0, "inserted": 0, "duplicated": 0,
                    "bad": 0, "skipped": True}
        if db.get(SessionRecord, session_id) is None:
            db.add(SessionRecord(id=session_id, name=f"HTTP 会话 {session_id}", sensor="fake-fastjson"))
            db.commit()

        name = f"file:{str(path)}"
        row = db.get(CollectorState, name)
        offset = 0 if from_start or row is None else row.offset
        lines, new_offset = read_new_lines(path, offset)
        stats["read"] = len(lines)

        for line in lines:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                stats["bad"] += 1
                continue
            n = normalize(rec)
            stats["parsed"] += 1

            exists = db.query(EventRecord).filter_by(dedup_key=n["dedup_key"]).first()
            if exists:
                stats["duplicated"] += 1
                continue
            if dry_run:
                stats["inserted"] += 1
                continue
            db.add(EventRecord(session_id=session_id, **n))
            stats["inserted"] += 1

        if not dry_run:
            if row is None:
                db.add(CollectorState(name=name, offset=new_offset))
            else:
                row.offset = new_offset
            db.commit()
    return stats


def main() -> int:
    import argparse
    import logging

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description="HTTP 访问日志采集")
    ap.add_argument("--file", required=True)
    ap.add_argument("--session-id", type=int, default=1)
    ap.add_argument("--from-start", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    from pathlib import Path
    stats = collect_file(Path(args.file), args.session_id,
                         from_start=args.from_start, dry_run=args.dry_run)
    logging.info("read=%d parsed=%d inserted=%d dup=%d bad=%d", stats["read"],
                 stats["parsed"], stats["inserted"], stats["duplicated"], stats["bad"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
