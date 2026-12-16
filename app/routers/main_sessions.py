"""主会话（多会话管理）：每个会话保存导入的流量、下发命令与 Agent 结果。"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..core.deps import require_analyst, require_viewer
from ..core.errors import ApiError
from ..db import SessionLocal, get_db
from ..models import (MainSession, MainSessionMessage, MainTask, MainTaskRun, User)
from ..agents.flowchart import ensure_graph_svg
from ..services import agent_registry

logger = logging.getLogger("app.main_sessions")

router = APIRouter(tags=["main-sessions"])


class CreateReq(BaseModel):
    title: str | None = None


class PatchReq(BaseModel):
    title: str | None = None
    target: Any = None


class MessageReq(BaseModel):
    role: str = "user"
    text: str
    meta: str = ""


def _out(s: MainSession) -> dict:
    return {
        "id": s.id,
        "title": s.title,
        "created_by": s.created_by,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "updated_at": s.updated_at.isoformat() if s.updated_at else None,
    }


def _get(db: Session, sid: int) -> MainSession:
    s = db.get(MainSession, sid)
    if s is None:
        raise ApiError("MAIN_SESSION_NOT_FOUND", f"主会话 {sid} 不存在", status_code=404)
    return s


@router.get("/main-sessions", summary="主会话列表")
def list_sessions(agent: str | None = Query(None), db: Session = Depends(get_db),
                  user: User = Depends(require_viewer)):
    counts = dict(db.execute(
        select(MainSessionMessage.main_session_id, func.count())
        .group_by(MainSessionMessage.main_session_id)
    ).all())
    agent_rows = db.execute(
        select(MainTask.main_session_id, MainTaskRun.agent)
        .join(MainTaskRun, MainTaskRun.task_id == MainTask.id)
        .distinct()
    ).all()
    agents_by: dict[int, list[str]] = {}
    for mid, ag in agent_rows:
        agents_by.setdefault(mid, []).append(ag)
    rows = db.scalars(
        select(MainSession).order_by(MainSession.updated_at.desc(), MainSession.id.desc())
    ).all()
    out = []
    for s in rows:
        agents = sorted(set(agents_by.get(s.id, [])))
        if agent and agent not in agents:
            continue
        out.append({**_out(s), "message_count": int(counts.get(s.id, 0)), "agents": agents})
    return out


@router.post("/main-sessions", summary="新建主会话")
def create_session(payload: CreateReq | None = None, db: Session = Depends(get_db),
                   user: User = Depends(require_analyst)):
    title = ((payload.title if payload else None) or "新会话").strip()[:120] or "新会话"
    s = MainSession(title=title, created_by=user.username)
    db.add(s)
    db.commit()
    db.refresh(s)
    return {**_out(s), "message_count": 0, "target": None, "messages": []}


@router.get("/main-sessions/{sid}", summary="主会话详情（含消息与已选数据）")
def get_session(sid: int, db: Session = Depends(get_db),
                user: User = Depends(require_viewer)):
    s = _get(db, sid)
    msgs = db.scalars(
        select(MainSessionMessage)
        .where(MainSessionMessage.main_session_id == sid)
        .order_by(MainSessionMessage.id.asc())
    ).all()
    target = None
    if s.target:
        try:
            target = json.loads(s.target)
        except json.JSONDecodeError:
            target = None
    return {
        "session": _out(s),
        "target": target,
        "messages": [
            {"id": m.id, "role": m.role, "text": m.text, "meta": m.meta,
             "created_at": m.created_at.isoformat() if m.created_at else None}
            for m in msgs
        ],
    }


@router.patch("/main-sessions/{sid}", summary="修改主会话（标题 / 已选数据）")
def patch_session(sid: int, payload: PatchReq, db: Session = Depends(get_db),
                  user: User = Depends(require_analyst)):
    s = _get(db, sid)
    patch = payload.model_dump(exclude_unset=True)
    if "title" in patch and patch["title"] is not None:
        s.title = (str(patch["title"]).strip() or "新会话")[:120]
    if "target" in patch:
        s.target = (json.dumps(patch["target"], ensure_ascii=False)
                    if patch["target"] is not None else "")
    s.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(s)
    return _out(s)


@router.delete("/main-sessions/{sid}", summary="删除主会话")
def delete_session(sid: int, db: Session = Depends(get_db),
                   user: User = Depends(require_analyst)):
    s = _get(db, sid)
    task_ids = db.scalars(
        select(MainTask.id).where(MainTask.main_session_id == sid)
    ).all()
    if task_ids:
        db.query(MainTaskRun).filter(
            MainTaskRun.task_id.in_(task_ids)).delete(synchronize_session=False)
        db.query(MainTask).filter(
            MainTask.id.in_(task_ids)).delete(synchronize_session=False)
    db.query(MainSessionMessage).filter(
        MainSessionMessage.main_session_id == sid).delete(synchronize_session=False)
    db.delete(s)
    db.commit()
    return {"ok": True, "id": sid}


@router.post("/main-sessions/{sid}/messages", summary="追加主会话消息")
def add_message(sid: int, payload: MessageReq, db: Session = Depends(get_db),
                user: User = Depends(require_analyst)):
    s = _get(db, sid)
    role = payload.role if payload.role in ("user", "ai", "system") else "user"
    m = MainSessionMessage(main_session_id=sid, role=role,
                           text=(payload.text or "")[:20000],
                           meta=(payload.meta or "")[:1000])
    db.add(m)
    s.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(m)
    return {"id": m.id, "role": m.role, "text": m.text, "meta": m.meta,
            "created_at": m.created_at.isoformat() if m.created_at else None}


# ---------------------------------------------------------------------------
# 下发任务（后台执行 + 进度查询）
# ---------------------------------------------------------------------------
class TaskReq(BaseModel):
    agents: list[str] | None = None
    command: str = ""
    target: dict = {}
    message: str = ""


def _task_runs(db: Session, task_id: int) -> list[MainTaskRun]:
    return list(db.scalars(
        select(MainTaskRun).where(MainTaskRun.task_id == task_id).order_by(MainTaskRun.id.asc())
    ).all())


def _task_out(task: MainTask, runs: list[MainTaskRun]) -> dict:
    runs_out = []
    for r in runs:
        try:
            result = json.loads(r.result) if r.result else None
        except json.JSONDecodeError:
            result = None
        result = ensure_graph_svg(result)
        runs_out.append({
            "agent": r.agent,
            "status": r.status,
            "progress": r.progress,
            "summary": r.summary,
            "result": result,
        })
    return {
        "id": task.id,
        "main_session_id": task.main_session_id,
        "status": task.status,
        "command": task.command,
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "started_at": task.started_at.isoformat() if task.started_at else None,
        "finished_at": task.finished_at.isoformat() if task.finished_at else None,
        "runs": runs_out,
    }


def _parse_dt(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _extract_text(result, summary: str = "") -> str:
    if isinstance(result, dict):
        for key in ("narrative", "summary", "strategy", "error"):
            if result.get(key):
                return str(result[key])[:20000]
    return (summary or "")[:20000]


@router.post("/main-sessions/{sid}/tasks", summary="创建主会话下发任务（后台执行）")
def create_task(sid: int, payload: TaskReq, background_tasks: BackgroundTasks,
                db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    conv = _get(db, sid)
    agents = [a for a in (payload.agents or []) if a]
    if not agents:
        agents = agent_registry.enabled_keys(db)
    if not agents:
        raise ApiError("NO_AGENT", "没有可用的 Agent", status_code=400)
    target = dict(payload.target or {})
    if target.get("mode") not in ("attacker", "traffic"):
        raise ApiError("INVALID_TARGET", "target.mode 必须是 attacker 或 traffic", status_code=400)
    if target.get("mode") == "traffic":
        from ..services import system_settings
        if not system_settings.get("traffic_capture"):
            raise ApiError("TRAFFIC_CAPTURE_OFF", "流量捕获已关闭，请先在「设置 → 通用设置」中开启",
                           status_code=403)

    task = MainTask(
        main_session_id=sid,
        command=(payload.command or "").strip()[:2000],
        config=json.dumps({"agents": agents, "target": target}, ensure_ascii=False),
        status="queued",
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    for a in agents:
        db.add(MainTaskRun(task_id=task.id, agent=a, status="queued", progress=0))
    if (payload.message or "").strip():
        db.add(MainSessionMessage(main_session_id=sid, role="user",
                                  text=payload.message.strip()[:20000], meta="下发工作命令"))
    conv.updated_at = datetime.now(timezone.utc)
    db.commit()
    runs = _task_runs(db, task.id)
    background_tasks.add_task(_execute_task, task.id)
    return _task_out(task, runs)


@router.get("/main-tasks/{task_id}", summary="查询任务进度")
def get_task(task_id: int, db: Session = Depends(get_db),
             user: User = Depends(require_viewer)):
    task = db.get(MainTask, task_id)
    if task is None:
        raise ApiError("TASK_NOT_FOUND", f"任务 {task_id} 不存在", status_code=404)
    return _task_out(task, _task_runs(db, task.id))


@router.get("/main-sessions/{sid}/tasks", summary="主会话的任务列表（最新在前）")
def list_tasks(sid: int, limit: int = Query(10, ge=1, le=50),
               db: Session = Depends(get_db), user: User = Depends(require_viewer)):
    _get(db, sid)
    tasks = db.scalars(
        select(MainTask).where(MainTask.main_session_id == sid)
        .order_by(MainTask.id.desc()).limit(limit)
    ).all()
    return [_task_out(t, _task_runs(db, t.id)) for t in tasks]


async def _execute_task(task_id: int) -> None:
    """后台执行任务：两种目标（攻击者 / 选中流量），实时更新每个 Agent 的进度与结果。"""
    from ..agents.orchestrator import run_pipeline, run_selection

    db = SessionLocal()
    try:
        task = db.get(MainTask, task_id)
        if task is None or task.status != "queued":
            return
        task.status = "running"
        task.started_at = datetime.now(timezone.utc)
        db.commit()
        cfg = json.loads(task.config or "{}")
        agents = cfg.get("agents") or []
        target = cfg.get("target") or {}
        task_runs = {r.agent: r for r in _task_runs(db, task.id)}

        def on_progress(agent_name: str, status: str, progress: int) -> None:
            tr = task_runs.get(agent_name)
            if tr is None:
                return
            tr.status = status
            tr.progress = progress
            if status == "running" and tr.started_at is None:
                tr.started_at = datetime.now(timezone.utc)
            if status in ("done", "error"):
                tr.finished_at = datetime.now(timezone.utc)
            db.commit()

        try:
            if target.get("mode") == "attacker":
                runs = await run_pipeline(
                    db, int(target.get("session_id")), target.get("src_ip"),
                    agents=agents or None, instruction=task.command or None,
                    break_on_error=False, on_progress=on_progress)
                results = []
                for r in runs:
                    result = None
                    if r.result:
                        try:
                            result = json.loads(r.result)
                        except json.JSONDecodeError:
                            result = None
                    results.append({"agent": r.agent, "status": r.status,
                                    "summary": r.summary, "result": result})
            else:
                sel = await run_selection(
                    db, agents=agents or None, session_id=target.get("session_id"),
                    src_ips=target.get("src_ips") or None,
                    event_ids=target.get("event_ids") or None,
                    start=_parse_dt(target.get("start")), end=_parse_dt(target.get("end")),
                    instruction=task.command or None, on_progress=on_progress)
                results = sel.get("runs") or []

            for r in results:
                tr = task_runs.get(r["agent"])
                if tr is not None:
                    tr.status = r.get("status") or "done"
                    tr.progress = 100
                    tr.summary = str(r.get("summary") or "")[:500]
                    if r.get("result") is not None:
                        tr.result = json.dumps(r["result"], ensure_ascii=False)[:60000]
                    tr.finished_at = datetime.now(timezone.utc)
            conv = db.get(MainSession, task.main_session_id)
            if conv is not None:
                conv.updated_at = datetime.now(timezone.utc)
            task.status = "done"
            task.finished_at = datetime.now(timezone.utc)
            db.commit()
        except Exception as exc:  # noqa: BLE001
            logger.exception("main task=%s 失败", task_id)
            db.rollback()
            task = db.get(MainTask, task_id)
            if task is not None:
                task.status = "error"
                task.finished_at = datetime.now(timezone.utc)
                db.commit()
    finally:
        db.close()


