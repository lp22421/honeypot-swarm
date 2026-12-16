"""
全流量 Agent 分析汇总：把主会话里「从全流量选择数据并下发给 Agent」的任务结果，
整理成异常日志分析页可直接展示的记录。
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..agents.flowchart import ensure_graph_svg
from ..models import AgentDef, MainSession, MainTask, MainTaskRun

# 旧版五 Agent 时代的结果仍可汇总展示，但要标明角色与「旧版」
LEGACY_NAMES = {
    "observer": "观测 Agent（旧版）",
    "profiler": "画像 Agent（旧版）",
    "critic": "校验 Agent（旧版）",
    "intel": "情报 Agent（旧版）",
    "designer": "布景 Agent（旧版）",
}


def _json(text: str, default=None):
    if not text:
        return default
    try:
        return json.loads(text)
    except (TypeError, json.JSONDecodeError):
        return default


def _parse_dt(value):
    if not value:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _target_events(db: Session, target: dict) -> list:
    if not isinstance(target, dict):
        return []
    from ..agents.orchestrator import query_traffic_events

    try:
        return query_traffic_events(
            db,
            session_id=target.get("session_id"),
            src_ips=target.get("src_ips") or None,
            start=_parse_dt(target.get("start")),
            end=_parse_dt(target.get("end")),
            event_ids=target.get("event_ids") or None,
        )
    except Exception:  # noqa: BLE001
        return []


def _label(target: dict, selection: dict, count: int, src_ips: list[str]) -> str:
    if selection.get("label"):
        return str(selection["label"])[:200]
    parts: list[str] = []
    if target.get("session_id") is not None:
        parts.append(f"会话 {target['session_id']}")
    if src_ips:
        parts.append("IP " + "、".join(src_ips))
    elif target.get("src_ips"):
        parts.append("IP " + "、".join(str(x) for x in target["src_ips"]))
    if target.get("start") or target.get("end"):
        parts.append(f"{target.get('start') or '最早'} ~ {target.get('end') or '最晚'}")
    if target.get("event_ids"):
        parts.append(f"选中 {len(target['event_ids'])} 条")
    parts.append(f"{count} 条流量")
    return " · ".join(parts)[:200]


def traffic_analysis_records(db: Session, limit: int = 20) -> list[dict]:
    """最新的全流量分析任务（按任务时间倒序）。

    每条记录包含：目标/会话、各 Agent 的状态与结论摘要，以及分析总结攻击链 Agent 的
    风险 / 意图 / 攻击链摘要和意图绘图 Agent 的图结构，供异常日志分析页汇总展示。
    """
    tasks = list(db.scalars(
        select(MainTask).order_by(MainTask.id.desc()).limit(max(limit * 5, 100))
    ))
    records: list[dict] = []
    scope_index: dict[tuple, dict] = {}

    for task in tasks:
        if len(records) >= limit:
            break
        cfg = _json(task.config, {}) or {}
        target = cfg.get("target") or {}
        if not isinstance(target, dict) or target.get("mode") != "traffic":
            continue
        runs = list(db.scalars(
            select(MainTaskRun).where(MainTaskRun.task_id == task.id).order_by(MainTaskRun.id)
        ))
        if not runs:
            continue

        conv = db.get(MainSession, task.main_session_id)
        conv_target = _json(conv.target, {}) if conv is not None else {}
        selection = conv_target.get("selection") if isinstance(conv_target, dict) else {}
        if not isinstance(selection, dict):
            selection = {}

        events = _target_events(db, target)
        src_ips = sorted({e.src_ip for e in events if e.src_ip})
        session_ids = sorted({e.session_id for e in events if e.session_id})
        count = len(events)
        if count == 0:
            count = int(selection.get("count") or 0)

        agents: list[dict] = []
        summary = {
            "chain_summary": "",
            "intent_label": "",
            "risk_level": "",
            "risk_label": "",
            "iocs_count": 0,
            "actions_count": 0,
            "verdict": "",
            "issues_count": 0,
            "attack_method": "",
            "attack_method_principle": "",
            "skills_applied": [],
        }
        graph = None

        # 旧版五 Agent 的分析结果仍然汇总，但明确标记为「旧版」，避免与新三 Agent 混淆
        legacy = False
        for run in runs:
            result = _json(run.result, {}) or {}
            if run.agent in ("critic", "intel"):
                legacy = True
            if run.status == "done" and run.agent == "profiler" and "chain_summary" not in result:
                legacy = True
            if run.status == "done" and run.agent == "designer" and "nodes" not in result:
                legacy = True

        for run in runs:
            if not legacy and run.agent in ("critic", "intel"):
                continue
            result = _json(run.result, {}) or {}
            defn = db.get(AgentDef, run.agent)
            if legacy and run.agent in LEGACY_NAMES:
                name = LEGACY_NAMES[run.agent]
            else:
                name = defn.name if defn is not None else run.agent
            narrative = ""
            if isinstance(result, dict):
                narrative = (result.get("narrative") or result.get("summary")
                             or result.get("strategy") or "")
            if not narrative:
                narrative = run.summary or ""
            agents.append({
                "agent": run.agent,
                "name": name,
                "status": run.status,
                "narrative": str(narrative)[:4000],
                "summary": run.summary or "",
            })
            if not isinstance(result, dict):
                continue
            if run.agent == "profiler" and result:
                summary = {
                    "chain_summary": str(result.get("chain_summary") or ""),
                    "intent_label": str(result.get("intent_label") or ""),
                    "risk_level": str(result.get("risk_level") or ""),
                    "risk_label": str(result.get("risk_label") or ""),
                    "iocs_count": len(result.get("iocs") or []),
                    "actions_count": len(result.get("actions") or []),
                    "verdict": str(result.get("verdict") or ""),
                    "issues_count": len(result.get("issues") or []),
                    "attack_method": str(result.get("attack_method") or ""),
                    "attack_method_principle": str(result.get("attack_method_principle") or ""),
                    "skills_applied": [str(x) for x in (result.get("skills_applied") or [])],
                }
            if run.agent == "designer" and result.get("nodes"):
                graph = {
                    "title": result.get("title") or "攻击链意图图",
                    "intent": result.get("intent") or "",
                    "intent_label": result.get("intent_label") or "",
                    "risk_level": result.get("risk_level") or "",
                    "risk_label": result.get("risk_label") or "",
                    "source_ip": result.get("source_ip") or "",
                    "nodes": result.get("nodes") or [],
                    "edges": result.get("edges") or [],
                    "narrative": result.get("narrative") or "",
                    "confidence": result.get("confidence"),
                }
                if not summary["risk_level"]:
                    summary["risk_level"] = str(result.get("risk_level") or "")
                    summary["risk_label"] = str(result.get("risk_label") or "")
                if not summary["intent_label"]:
                    summary["intent_label"] = str(result.get("intent_label") or "")

        if not agents:
            continue
        session_id = target.get("session_id")
        label = _label(target, selection, count, src_ips)
        scope_key = (task.main_session_id, label)
        existing = scope_index.get(scope_key)
        if existing is not None:
            # 同一会话、同一范围重复下发的分析，只展示最新一次，并记录历史次数
            existing["history_count"] = int(existing.get("history_count", 1)) + 1
            continue
        record = {
            "task_id": task.id,
            "main_session_id": task.main_session_id,
            "main_session_title": conv.title if conv is not None else "",
            "status": task.status,
            "command": task.command or "",
            "created_at": task.created_at.isoformat() if task.created_at else None,
            "finished_at": task.finished_at.isoformat() if task.finished_at else None,
            "label": label,
            "events": count,
            "session_id": session_id,
            "session_ids": session_ids,
            "src_ips": src_ips,
            "target": target,
            "agents": agents,
            "summary": summary,
            "graph": ensure_graph_svg(graph),
            "legacy": legacy,
            "history_count": 1,
        }
        records.append(record)
        scope_index[scope_key] = record

    return records




