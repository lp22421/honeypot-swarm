"""
处置服务：把情报报告变成可审批、可执行、可追溯的处置单。

流程：
    情报建议 → 生成处置单(pending)
      → 人工审批(approved / rejected)
      → 模拟执行(executed)
      → 每一步写审计
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AgentRun, AuditLog, Disposition, SessionRecord

logger = logging.getLogger("app.disposition")

# 建议文本 -> (动作类型, 是否可自动执行)
_TYPE_RULES: list[tuple[str, str, bool]] = [
    ("封禁", "block_ip", True),
    ("轮换", "rotate_credential", True),
    ("隔离", "isolate_host", True),
    ("审计", "audit_data", True),
    ("收敛", "reduce_surface", True),
    ("日志留存", "enable_logging", True),
    ("人工复核", "manual_review", False),
]

# 模拟执行器：真实环境下这里换成 OPNsense / EDR 的 API 调用
_SIMULATED_RESULT = {
    "block_ip": "模拟执行：已向防火墙下发封禁规则（dry-run，未真实生效）",
    "rotate_credential": "模拟执行：已标记凭据为待轮换（dry-run）",
    "isolate_host": "模拟执行：已生成主机隔离工单（dry-run）",
    "audit_data": "模拟执行：已创建数据导出审计任务（dry-run）",
    "reduce_surface": "模拟执行：已生成暴露面收敛清单（dry-run）",
    "enable_logging": "模拟执行：已下发日志留存策略（dry-run）",
    "manual_review": "该动作需人工处理，不支持自动执行",
}


def _audit(db: Session, session_id: int, disposition_id: int, actor: str,
           action: str, target: str, result: str = "success", detail: str = "") -> None:
    db.add(AuditLog(
        session_id=session_id, disposition_id=disposition_id, actor=actor,
        action=action, target=target, result=result, detail=detail,
    ))


def _classify(text: str) -> tuple[str, bool]:
    for kw, action_type, executable in _TYPE_RULES:
        if kw in text:
            return action_type, executable
    return "observe", True


def _primary_ip(report: dict) -> str:
    for ioc in report.get("iocs") or []:
        if ioc.get("type") == "ip":
            return ioc.get("value", "")
    return ""


def generate(db: Session, session_id: int, actor: str = "system") -> list[Disposition]:
    """从最新情报报告生成处置单；已存在未审批的会先清掉再生成。"""
    if not db.get(SessionRecord, session_id):
        raise ValueError("session not found")

    report = None
    # 新版本：动作建议在「分析总结攻击链 Agent」(profiler) 的合并结果里；兼容旧的 intel 结果
    for agent_key in ("profiler", "intel"):
        run = db.scalar(
            select(AgentRun).where(AgentRun.session_id == session_id, AgentRun.agent == agent_key)
        )
        if run is None or run.status != "done" or not run.result:
            continue
        try:
            candidate = json.loads(run.result)
        except json.JSONDecodeError:
            continue
        if candidate.get("actions"):
            report = candidate
            break
    if report is None:
        raise ValueError("尚无攻击链分析报告，请先运行分析")

    # 清掉上一轮未审批的，保留已审批/已执行的（历史不能丢）
    for old in db.scalars(
        select(Disposition).where(Disposition.session_id == session_id,
                                  Disposition.status == "pending")
    ).all():
        db.delete(old)
    db.commit()

    ip = _primary_ip(report)
    created: list[Disposition] = []
    for action in report.get("actions") or []:
        text = action.get("action", "")
        action_type, executable = _classify(text)
        target = ip if action_type == "block_ip" and ip else "—"
        d = Disposition(
            session_id=session_id,
            action_type=action_type,
            action_text=text,
            target=target,
            reason=action.get("reason", ""),
            priority=int(action.get("priority", 3)),
            risk_level=report.get("risk_level", "low"),
            status="pending",
            executable=1 if executable else 0,
        )
        db.add(d)
        created.append(d)

    db.flush()
    for d in created:
        _audit(db, session_id, d.id, actor, "create_disposition", d.target,
               detail=d.action_text)

    db.commit()
    for d in created:
        db.refresh(d)
    return created


def approve(db: Session, disposition_id: int, actor: str = "security-admin") -> Disposition:
    d = db.get(Disposition, disposition_id)
    if d is None:
        raise ValueError("处置单不存在")
    if d.status != "pending":
        raise ValueError(f"当前状态为 {d.status}，不能审批")

    d.status = "approved"
    d.decided_by = actor
    d.decided_at = datetime.now(timezone.utc)
    _audit(db, d.session_id, d.id, actor, "approve", d.target, detail=d.action_text)
    db.commit()

    # 审批通过后立即执行（真实环境应异步下发）
    return execute(db, disposition_id, actor=actor)


def reject(db: Session, disposition_id: int, actor: str = "security-admin",
           reason: str = "") -> Disposition:
    d = db.get(Disposition, disposition_id)
    if d is None:
        raise ValueError("处置单不存在")
    if d.status != "pending":
        raise ValueError(f"当前状态为 {d.status}，不能驳回")

    d.status = "rejected"
    d.decided_by = actor
    d.decided_at = datetime.now(timezone.utc)
    d.result = reason or "人工驳回"
    _audit(db, d.session_id, d.id, actor, "reject", d.target, detail=d.result)
    db.commit()
    db.refresh(d)
    return d


def execute(db: Session, disposition_id: int, actor: str = "system") -> Disposition:
    d = db.get(Disposition, disposition_id)
    if d is None:
        raise ValueError("处置单不存在")
    if d.status != "approved":
        raise ValueError(f"只有已审批的处置单可以执行（当前 {d.status}）")
    if not d.executable:
        d.status = "failed"
        d.result = "该动作需人工处理，自动执行被拒绝"
        _audit(db, d.session_id, d.id, actor, "execute", d.target, "blocked", d.result)
        db.commit()
        db.refresh(d)
        return d

    d.status = "executed"
    d.result = _SIMULATED_RESULT.get(d.action_type, "模拟执行完成")
    d.executed_at = datetime.now(timezone.utc)
    _audit(db, d.session_id, d.id, actor, "execute", d.target, "success", d.result)
    db.commit()
    db.refresh(d)
    logger.info("disposition %s executed (%s)", d.id, d.action_type)
    return d


def list_for_session(db: Session, session_id: int) -> list[Disposition]:
    return list(db.scalars(
        select(Disposition)
        .where(Disposition.session_id == session_id)
        .order_by(Disposition.priority.asc(), Disposition.id.asc())
    ))


def audit_for_session(db: Session, session_id: int, limit: int = 100) -> list[AuditLog]:
    return list(db.scalars(
        select(AuditLog)
        .where(AuditLog.session_id == session_id)
        .order_by(AuditLog.id.desc())
        .limit(limit)
    ))
