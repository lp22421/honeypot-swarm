"""
攻击者聚合：把「采集会话」里的多个攻击者拆开。

一次攻击 = 一个来源 IP（跨多次 SSH 会话合并）。
按阶段给出攻击链，并让五 Agent 可以只针对这一个攻击者跑一遍。
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import EventRecord
from . import families

CHAIN_ORDER = [
    "recon", "brute_force", "initial_access", "discovery",
    "credential_access", "lateral", "collection", "execution", "evasion",
]
CHAIN_LABEL = {
    "recon": "侦察", "brute_force": "暴力破解", "initial_access": "初始访问",
    "discovery": "环境发现", "credential_access": "凭据访问", "lateral": "横向移动",
    "collection": "数据收集", "execution": "命令执行", "evasion": "痕迹清理",
}
SKIP_STAGES = {"session", "unknown"}

# ---- 流量分类：先判定哪些是攻击行为，再按 IP 整合成攻击链 ----
ATTACK_STAGES = {
    "brute_force", "initial_access", "discovery", "credential_access",
    "lateral", "collection", "execution", "evasion",
}
ATTACK_EVENT_TYPES = {
    "exploit_attempt", "webshell_access", "command_exec",
    "auth_success", "auth_failure", "command", "command_failed",
}
ATTACK_EVENTID_PREFIX = ("http.fastjson", "http.webshell", "http.exec", "http.cred")


def is_attack_event(e) -> bool:
    """一条事件是否属于攻击行为（不依赖同 IP 的其它事件）。"""
    if (e.event_type or "") in ATTACK_EVENT_TYPES:
        return True
    if (e.stage or "") in ATTACK_STAGES:
        return True
    return (e.eventid or "").startswith(ATTACK_EVENTID_PREFIX)


def attack_condition():
    """SQL 过滤条件：攻击行为事件（口径与 is_attack_event 一致）。"""
    from sqlalchemy import or_

    from ..models import EventRecord

    return or_(
        EventRecord.event_type.in_(tuple(ATTACK_EVENT_TYPES)),
        EventRecord.stage.in_(tuple(ATTACK_STAGES)),
        *[EventRecord.eventid.like(f"{p}%") for p in ATTACK_EVENTID_PREFIX],
    )


def infer_attack_type(counts: dict[str, int]) -> tuple[str, str]:
    """由阶段分布判断「这是一次什么攻击」。"""
    if counts.get("collection"):
        return "data_theft", "数据窃取型攻击"
    if counts.get("lateral"):
        return "lateral_movement", "横向移动型攻击"
    if counts.get("credential_access"):
        return "credential_harvest", "凭据窃取型攻击"
    if counts.get("brute_force") and counts.get("initial_access"):
        return "brute_force_success", "口令爆破并成功登录"
    if counts.get("brute_force"):
        return "brute_force", "口令爆破尝试"
    if counts.get("discovery") or counts.get("initial_access"):
        return "recon_discovery", "侦察探测"
    if counts.get("recon"):
        return "handshake", "连接侦察（无命令）"
    return "unknown", "未分类"


def risk_of(counts: dict[str, int], max_severity: int) -> str:
    if counts.get("collection") or counts.get("lateral"):
        return "high"
    if counts.get("credential_access") or counts.get("initial_access"):
        return "medium"
    if counts.get("brute_force") or counts.get("discovery"):
        return "low"
    return "info"


def _events(db: Session, session_id: int) -> list[EventRecord]:
    return list(db.scalars(
        select(EventRecord)
        .where(EventRecord.session_id == session_id)
        .order_by(EventRecord.ts.asc(), EventRecord.id.asc())
    ))


def list_attackers(db: Session, session_id: int) -> list[dict]:
    """按来源 IP 聚合为「攻击者」。"""
    groups: dict[str, list[EventRecord]] = defaultdict(list)
    for e in _events(db, session_id):
        groups[e.src_ip or "unknown"].append(e)

    out: list[dict] = []
    for ip, evs in groups.items():
        counts: dict[str, int] = defaultdict(int)
        for e in evs:
            counts[e.stage] += 1

        attack_evs = [e for e in evs if is_attack_event(e)]
        is_attack = bool(attack_evs)

        stage_counts = {k: v for k, v in counts.items() if k not in SKIP_STAGES}
        stage_path = [s for s in CHAIN_ORDER if s in stage_counts]
        attack_type, attack_label = infer_attack_type(counts)

        # 家族识别：fastjson 等具体攻击类型
        fam = families.describe(evs)
        family = fam[0] if fam else None
        steps: list[dict] = []
        recommendations: list[dict] = []
        if fam:
            attack_label = fam[1]
            if fam[0] == "fastjson":
                attack_type = "fastjson_rce"
                steps = families.fastjson_steps(evs)
                recommendations = families.fastjson_actions(ip)

        keys = {e.session_key for e in evs if e.session_key}
        ts_list = [e.ts for e in evs if e.ts]
        first_seen = min(ts_list).isoformat() if ts_list else None
        last_seen = max(ts_list).isoformat() if ts_list else None

        out.append({
            "session_id": session_id,
            "src_ip": ip,
            "attack_type": attack_type,
            "attack_label": attack_label,
            "family": family,
            "steps": steps,
            "recommendations": recommendations,
            "risk": "high" if family else risk_of(counts, max((e.severity for e in evs), default=0)),
            "events": len(evs),
            "commands": sum(1 for e in evs if e.event_type in (
                "command", "http_request", "exploit_attempt", "webshell_access", "command_exec")),
            "logins": sum(1 for e in evs if e.event_type == "auth_success"),
            "max_severity": max((e.severity for e in evs), default=0),
            "sessions": len(keys),
            "is_attack": is_attack,
            "attack_events": len(attack_evs),
            "normal_events": len(evs) - len(attack_evs),
            "stage_counts": stage_counts,
            "stage_path": stage_path,
            "chain": ([{"stage": s, "label": CHAIN_LABEL[s], "count": stage_counts[s]}
                       for s in stage_path] if is_attack else []),
            "first_seen": first_seen,
            "last_seen": last_seen,
        })

    # 风险高的、事件多的排前面
    out.sort(key=lambda a: ({"info": 0, "low": 1, "medium": 2, "high": 3}[a["risk"]],
                            a["max_severity"], a["events"]), reverse=True)
    return out


def events_of(db: Session, session_id: int, src_ip: str) -> list[EventRecord]:
    return list(db.scalars(
        select(EventRecord)
        .where(EventRecord.session_id == session_id, EventRecord.src_ip == src_ip)
        .order_by(EventRecord.ts.asc(), EventRecord.id.asc())
    ))

