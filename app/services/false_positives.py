"""
误报识别：业务正常流量被阶段规则判成了攻击。

判定口径（保守，只抓明显正常的）：
  · 攻击者没有任何攻击阶段（爆破/登录/凭据/横向/收集/执行/清理）
  · 没有任何攻击事件（fastjson/webshell/exec/凭据读取）
  · 没有 auth_success / auth_failure / exploit_attempt 之类事件
  · 最大严重度 ≤ 45
  典型：全是 HTTP 200 的业务请求，却被阶段规则归为「侦察探测」。
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import SessionRecord
from . import attackers as atk

SUSPICIOUS_STAGES = {
    "brute_force", "initial_access", "credential_access",
    "lateral", "collection", "execution", "evasion",
}
SUSPICIOUS_EVENTID_PREFIX = ("http.fastjson", "http.webshell", "http.exec", "http.cred")
SUSPICIOUS_EVENT_TYPES = {
    "exploit_attempt", "webshell_access", "command_exec",
    "auth_success", "auth_failure",
}


def benign_reason(attacker: dict, events: list) -> str | None:
    """返回误报理由；不是误报返回 None。"""
    if not events:
        return None
    if any(stage in SUSPICIOUS_STAGES for stage in attacker.get("stage_counts", {})):
        return None
    if any((e.eventid or "").startswith(SUSPICIOUS_EVENTID_PREFIX) for e in events):
        return None
    if any(e.event_type in SUSPICIOUS_EVENT_TYPES for e in events):
        return None
    if max((int(e.severity or 0) for e in events)) > 45:
        return None

    http = [e for e in events if e.event_type == "http_request"]
    all_http = len(http) == len(events)
    if all_http and http:
        return ("全部是 HTTP 正常请求（无攻击特征），却被阶段规则归为「"
                f"{attacker.get('attack_label', '异常')}」")
    if not http:
        return "只有握手/低风险事件，没有任何攻击阶段，却被识别为攻击者"
    return None


def find(db: Session, session_id: int | None = None) -> list[dict]:
    """按「攻击者」维度找出疑似误报。"""
    if session_id is not None:
        sessions = [db.get(SessionRecord, session_id)] if db.get(SessionRecord, session_id) else []
    else:
        sessions = list(db.scalars(select(SessionRecord).order_by(SessionRecord.id.asc())))

    out: list[dict] = []
    for s in sessions:
        for a in atk.list_attackers(db, s.id):
            events = atk.events_of(db, s.id, a["src_ip"])
            reason = benign_reason(a, events)
            if not reason:
                if a.get("is_attack"):
                    continue
                reason = "未识别到攻击行为（分类为正常/上下文流量）"
            http = [e for e in events if e.event_type == "http_request"]
            out.append({
                "session_id": s.id,
                "session_name": s.name,
                "src_ip": a["src_ip"],
                "attack_type": a["attack_type"],
                "attack_label": a["attack_label"],
                "risk": a["risk"],
                "events": a["events"],
                "commands": a["commands"],
                "max_severity": a["max_severity"],
                "reason": reason,
                "kind": "http_business" if http else "handshake_only",
                "confidence": 0.8 if http else 0.5,
                "evidence_event_ids": [e.id for e in events[:5]],
            })

    out.sort(key=lambda x: x["confidence"], reverse=True)
    return out
