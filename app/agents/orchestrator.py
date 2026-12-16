"""
编排引擎

职责：
  · 按依赖顺序跑 Agent（信息搜集 → 分析总结攻击链 → 最终攻击链式意图绘图）
  · 把上游结果作为下游输入（真正的 handoff，不传自然语言）
  · 运行状态、结果、模型调用全部落库
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..llm.client import BoundLLM, InstructedLLM, get_llm
from ..models import AgentRun, AttackerRun, EventRecord, LLMCall, SessionRecord
from .base import AgentContext
from .observer import ObserverAgent
from .plotter import IntentPlotAgent
from .profiler import ProfilerAgent

logger = logging.getLogger("app.orchestrator")

AGENTS = {
    "observer": ObserverAgent(),
    "profiler": ProfilerAgent(),
    "designer": IntentPlotAgent(),
}

# 依赖顺序：前面的跑完，后面的才能跑
PIPELINE = ["observer", "profiler", "designer"]


def _inject_enabled(agent_name: str) -> bool:
    """操作约束注入开关：内置 / 自定义 Agent 分别控制。"""
    try:
        from ..services import system_settings
        key = "constraint_inject_builtin" if agent_name in AGENTS else "constraint_inject_custom"
        return bool(system_settings.get(key))
    except Exception:  # noqa: BLE001
        return True


def _apply_skills(llm, db, agent_name: str):
    """把管理员启用且适用于该 Agent 的 Skill 注入系统提示词。"""
    try:
        from ..llm.client import SkilledLLM
        from ..services.skills import skill_prompt
        text = skill_prompt(db, agent_name)
        if text:
            return SkilledLLM(llm, text)
    except Exception:  # noqa: BLE001
        logger.exception("加载 Skill 失败")
    return llm


def _skill_names(db, agent_name: str) -> list[str]:
    try:
        from ..services.skills import skill_names_for_agent
        return skill_names_for_agent(db, agent_name)
    except Exception:  # noqa: BLE001
        return []


async def _plan_mcp_tools(llm, db, agent_name: str, role_text: str,
                          instruction: str | None, events):
    """Agent 自主判断是否调用 MCP 工具；返回（可能包装过的 LLM，工具记录）。"""
    try:
        from ..llm.client import ToolContextLLM
        from ..services.mcp_tools import build_event_context, plan_and_call_mcp
        context_text = build_event_context(events, instruction or "")
        info = await plan_and_call_mcp(
            db, llm, agent_name, role_text, instruction or "", context_text)
        if not info:
            return llm, None
        if info.get("context"):
            llm = ToolContextLLM(llm, info["context"])
        return llm, info
    except Exception:  # noqa: BLE001
        logger.exception("Agent %s 的 MCP 工具判断 / 调用失败", agent_name)
        return llm, None


def _attach_mcp_info(result, mcp_info) -> None:
    if not isinstance(result, dict) or not mcp_info:
        return
    result["mcp_calls"] = mcp_info.get("calls") or []
    if mcp_info.get("tools"):
        result["mcp_tools"] = mcp_info.get("tools") or []
    if mcp_info.get("errors"):
        result["mcp_errors"] = mcp_info.get("errors") or []
    if mcp_info.get("servers"):
        result["mcp_servers"] = mcp_info.get("servers") or []


def _get_or_create_run(db: Session, session_id: int, agent: str,
                       src_ip: str | None = None):
    """src_ip 为空：会话级运行（AgentRun）；否则：攻击者级运行（AttackerRun）。"""
    if src_ip is None:
        run = db.scalar(
            select(AgentRun).where(AgentRun.session_id == session_id, AgentRun.agent == agent)
        )
        if run is None:
            run = AgentRun(session_id=session_id, agent=agent, status="idle", progress=0, summary="待命")
            db.add(run)
    else:
        run = db.scalar(
            select(AttackerRun).where(
                AttackerRun.session_id == session_id,
                AttackerRun.src_ip == src_ip,
                AttackerRun.agent == agent,
            )
        )
        if run is None:
            run = AttackerRun(session_id=session_id, src_ip=src_ip, agent=agent,
                              status="idle", progress=0, summary="待命")
            db.add(run)
    db.commit()
    db.refresh(run)
    return run


def _load_result(db: Session, session_id: int, agent: str,
                 src_ip: str | None = None) -> dict | None:
    """取某个 Agent 的已完成结果，作为下游输入。"""
    if src_ip is None:
        run = db.scalar(
            select(AgentRun).where(AgentRun.session_id == session_id, AgentRun.agent == agent)
        )
    else:
        run = db.scalar(
            select(AttackerRun).where(
                AttackerRun.session_id == session_id,
                AttackerRun.src_ip == src_ip,
                AttackerRun.agent == agent,
            )
        )
    if run is None or run.status != "done" or not run.result:
        return None
    try:
        return json.loads(run.result)
    except json.JSONDecodeError:
        return None


async def run_agent(db: Session, session_id: int, agent_name: str = "observer",
                    src_ip: str | None = None, instruction: str | None = None,
                    on_progress=None):
    from ..services import agent_registry

    def _p(status: str, progress: int) -> None:
        if on_progress is not None:
            try:
                on_progress(agent_name, status, progress)
            except Exception:  # noqa: BLE001
                logger.exception("progress callback failed")

    _p("running", 10)
    session = db.get(SessionRecord, session_id)
    if session is None:
        raise ValueError(f"会话 {session_id} 不存在")

    defn = agent_registry.get(db, agent_name)
    if defn is None or not defn.enabled:
        run = _get_or_create_run(db, session_id, agent_name, src_ip)
        run.status = "error"
        run.progress = 0
        run.summary = f"Agent 不存在或未启用：{agent_name}"[:200]
        run.finished_at = datetime.now(timezone.utc)
        db.commit()
        _p("error", 100)
        return run

    def _dep_ready(key: str) -> bool:
        d = agent_registry.get(db, key)
        return d is not None and bool(d.enabled)

    # 依赖处理：分析总结攻击链依赖信息搜集；意图绘图依赖信息搜集 + 分析总结攻击链
    # 若依赖的 Agent 已被删除/禁用，则跳过补跑，让当前 Agent 在缺少该输入时运行
    observation = None
    profile = None
    if agent_name in ("profiler", "designer"):
        observation = _load_result(db, session_id, "observer", src_ip)
        if observation is None and _dep_ready("observer"):
            logger.info("%s 缺少信息搜集结果，先运行信息搜集 Agent", agent_name)
            await run_agent(db, session_id, "observer", src_ip)
            observation = _load_result(db, session_id, "observer", src_ip)
    if agent_name == "designer":
        profile = _load_result(db, session_id, "profiler", src_ip)
        if profile is None and _dep_ready("profiler"):
            logger.info("意图绘图缺少攻击链分析结果，先运行分析总结攻击链 Agent")
            await run_agent(db, session_id, "profiler", src_ip)
            profile = _load_result(db, session_id, "profiler", src_ip)

    agent = AGENTS.get(agent_name)
    run = _get_or_create_run(db, session_id, agent_name, src_ip)

    run.status = "running"
    run.progress = 10
    run.summary = "正在分析…"
    run.started_at = datetime.now(timezone.utc)
    db.commit()

    try:
        stmt = select(EventRecord).where(EventRecord.session_id == session_id)
        if src_ip is not None:
            stmt = stmt.where(EventRecord.src_ip == src_ip)
        events = list(db.scalars(stmt.order_by(EventRecord.ts.asc(), EventRecord.id.asc())))

        if not events:
            run.status = "error"
            run.progress = 0
            run.summary = "该会话没有事件可分析"
            run.finished_at = datetime.now(timezone.utc)
            db.commit()
            _p("error", 100)
            return run

        from ..services import llm_settings
        model_name = (llm_settings.resolve(defn.model) if defn.model
                      else llm_settings.model_for(agent_name))
        llm = BoundLLM(get_llm(), model_name)
        if instruction and _inject_enabled(agent_name):
            llm = InstructedLLM(llm, instruction)
        llm = _apply_skills(llm, db, agent_name)
        role_text = defn.description or defn.prompt or defn.name
        llm, mcp_info = await _plan_mcp_tools(llm, db, agent_name, role_text, instruction, events)
        ctx = AgentContext(session_id=session_id, events=events,
                           llm=llm, db=db)
        _p("running", 60)

        if agent_name not in AGENTS:
            context = _custom_context(events)
            res = await ctx.llm.chat(
                messages=[
                    {"role": "system",
                     "content": defn.prompt or f"你是安全分析助手，任务是：{defn.name}"},
                    {"role": "user", "content": context},
                ],
                temperature=0.2, max_tokens=600,
                fake_draft=f"[{defn.name}] 基于 {len(events)} 条事件的简要分析（假模型草稿）",
            )
            result = {"agent": agent_name, "narrative": res.text.strip(),
                      "provider": res.provider, "tokens": res.total_tokens}
        elif agent_name == "designer":
            result = await agent.run(ctx, observation=observation, profile=profile)
        elif agent_name == "profiler":
            result = await agent.run(ctx, observation=observation)
        else:
            result = await agent.run(ctx)

        names = _skill_names(db, agent_name)
        if names and isinstance(result, dict):
            result["skills_applied"] = names
        _attach_mcp_info(result, mcp_info)

        if instruction:
            result["command"] = instruction
        run.status = "done"
        run.progress = 100
        run.summary = (result.get("narrative") or "")[:200]
        run.result = json.dumps(result, ensure_ascii=False)
        run.finished_at = datetime.now(timezone.utc)
        db.commit()

        db.add(
            LLMCall(
                session_id=session_id,
                agent=agent_name,
                provider=result.get("provider", ""),
                completion_tokens=int(result.get("tokens", 0)),
                ok=1,
            )
        )
        db.commit()

        logger.info("agent=%s session=%s 完成", agent_name, session_id)
        _p("done", 100)
        return run

    except Exception as exc:  # noqa: BLE001
        logger.exception("agent=%s session=%s 失败", agent_name, session_id)
        db.rollback()
        run = _get_or_create_run(db, session_id, agent_name, src_ip)
        run.status = "error"
        run.progress = 0
        run.summary = f"分析失败：{type(exc).__name__}: {exc}"[:200]
        run.finished_at = datetime.now(timezone.utc)
        db.commit()
        _p("error", 100)
        return run


def _custom_context(events) -> str:
    stages: dict[str, int] = {}
    cmds: list[str] = []
    for e in events:
        stages[e.stage] = stages.get(e.stage, 0) + 1
        if e.command:
            cmds.append(e.command[:160])
    lines = [f"共 {len(events)} 条事件，阶段分布：{stages}"]
    lines.extend(f"- {c}" for c in cmds[:25])
    lines.append("请基于以上事件给出你的分析结论。")
    return "\n".join(lines)


async def run_pipeline(db: Session, session_id: int, src_ip: str | None = None,
                       agents: list[str] | None = None,
                       instruction: str | None = None,
                       break_on_error: bool = True,
                       on_progress=None) -> list:
    """按顺序跑；给了 src_ip 只分析该攻击者；agents 指定本次调用哪些 Agent。"""
    from ..services import agent_registry

    if agents:
        names = [a for a in agents if a]
    else:
        names = agent_registry.enabled_keys(db) or PIPELINE
    results: list = []
    for name in names:
        results.append(await run_agent(db, session_id, name, src_ip, instruction,
                                       on_progress=on_progress))
        if results[-1].status != "done":
            logger.warning("pipeline 在 %s 中断", name)
            if break_on_error:
                break
    return results


def latest_results(db: Session, session_id: int, src_ip: str | None = None) -> list:
    if src_ip is None:
        stmt = select(AgentRun).where(AgentRun.session_id == session_id)
        return list(db.scalars(stmt.order_by(AgentRun.id.asc())).all())
    stmt = select(AttackerRun).where(
        AttackerRun.session_id == session_id, AttackerRun.src_ip == src_ip
    )
    return list(db.scalars(stmt.order_by(AttackerRun.id.asc())).all())

# ---------------------------------------------------------------------------
# 全流量选择分析：不按会话/攻击者落库，按任意筛选条件（时间 / IP）直接跑 Agent
# ---------------------------------------------------------------------------
_TRAFFIC_DEPENDENCIES: dict[str, list[str]] = {
    "observer": [],
    "profiler": ["observer"],
    "designer": ["observer", "profiler"],
}


def _as_naive_utc(dt):
    if dt is None:
        return None
    if getattr(dt, "tzinfo", None) is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def query_traffic_events(db: Session, *, session_id: int | None = None,
                         src_ips: list[str] | None = None,
                         start=None, end=None,
                         event_ids: list[int] | None = None) -> list[EventRecord]:
    """按会话 / IP / 时间范围筛选全流量事件（时间按 UTC 存库）。"""
    stmt = select(EventRecord)
    if session_id is not None:
        stmt = stmt.where(EventRecord.session_id == session_id)
    if src_ips:
        stmt = stmt.where(EventRecord.src_ip.in_(list(src_ips)))
    if event_ids:
        stmt = stmt.where(EventRecord.id.in_(list(event_ids)))
    start = _as_naive_utc(start)
    end = _as_naive_utc(end)
    if start is not None:
        stmt = stmt.where(EventRecord.ts >= start)
    if end is not None:
        stmt = stmt.where(EventRecord.ts <= end)
    return list(db.scalars(stmt.order_by(EventRecord.ts.asc(), EventRecord.id.asc())))


async def run_selection(db: Session, *, agents: list[str] | None = None,
                        session_id: int | None = None,
                        src_ips: list[str] | None = None,
                        start=None, end=None,
                        event_ids: list[int] | None = None,
                        instruction: str | None = None,
                        on_progress=None) -> dict:
    """对筛选出的流量跑 Agent，返回结果（不写入 agent_runs / attacker_runs）。

    依赖 Agent 自动按需计算（如只选了 designer，会在内存里先跑 observer → profiler）。
    """
    from ..services import agent_registry, llm_settings

    names = list(dict.fromkeys(a for a in (agents or []) if a))
    if not names:
        names = agent_registry.enabled_keys(db)

    events = query_traffic_events(db, session_id=session_id, src_ips=src_ips,
                                  start=start, end=end, event_ids=event_ids)
    if not events:
        return {"events": 0, "agents": names, "runs": []}

    memo: dict[str, dict | None] = {}

    def _ready(key: str) -> bool:
        d = agent_registry.get(db, key)
        return d is not None and bool(d.enabled)

    async def _invoke(name: str) -> dict | None:
        if name in memo:
            return memo[name]
        defn = agent_registry.get(db, name)
        if defn is None or not defn.enabled:
            memo[name] = None
            return None

        def _p(status: str, progress: int) -> None:
            if on_progress is not None:
                try:
                    on_progress(name, status, progress)
                except Exception:  # noqa: BLE001
                    logger.exception("progress callback failed")

        _p("running", 20)
        upstream: dict[str, dict | None] = {}
        try:
            from ..services import system_settings as _ss
            auto_deps = bool(_ss.get("experimental_auto_deps"))
        except Exception:  # noqa: BLE001
            auto_deps = True
        for dep in _TRAFFIC_DEPENDENCIES.get(name, []):
            upstream[dep] = await _invoke(dep) if auto_deps and _ready(dep) else None

        model_name = (llm_settings.resolve(defn.model) if defn.model
                      else llm_settings.model_for(name))
        llm = BoundLLM(get_llm(), model_name)
        if instruction and _inject_enabled(name):
            llm = InstructedLLM(llm, instruction)
        llm = _apply_skills(llm, db, name)
        role_text = defn.description or defn.prompt or defn.name
        llm, mcp_info = await _plan_mcp_tools(llm, db, name, role_text, instruction, events)
        ctx = AgentContext(session_id=session_id or 0, events=events, llm=llm, db=db)
        agent = AGENTS.get(name)
        _p("running", 60)
        try:
            if agent is None:
                context = _custom_context(events)
                res = await llm.chat(
                    messages=[
                        {"role": "system",
                         "content": defn.prompt or f"你是安全分析助手，任务是：{defn.name}"},
                        {"role": "user", "content": context},
                    ],
                    temperature=0.2, max_tokens=600,
                    fake_draft=f"[{defn.name}] 基于 {len(events)} 条事件的简要分析（假模型草稿）",
                )
                result = {"agent": name, "narrative": res.text.strip(),
                          "provider": res.provider, "tokens": res.total_tokens}
            elif name == "observer":
                result = await agent.run(ctx)
            elif name == "profiler":
                result = await agent.run(ctx, observation=upstream.get("observer"))
            else:  # designer：最终攻击链式意图绘图
                result = await agent.run(ctx, observation=upstream.get("observer"),
                                         profile=upstream.get("profiler"))
            if isinstance(result, dict):
                names = _skill_names(db, name)
                if names:
                    result["skills_applied"] = names
            _attach_mcp_info(result, mcp_info)
            if instruction and isinstance(result, dict):
                result["command"] = instruction
            memo[name] = result
            _p("done", 100)
            return result
        except Exception as exc:  # noqa: BLE001
            logger.exception("selection agent=%s 失败", name)
            memo[name] = {"agent": name, "error": str(exc)[:200]}
            _p("error", 100)
            return memo[name]

    runs: list[dict] = []
    for name in names:
        res = await _invoke(name)
        if res is None:
            runs.append({"agent": name, "status": "error", "summary": "Agent 不存在或未启用",
                         "result": None})
            continue
        err = res.get("error") if isinstance(res, dict) else None
        text = (res.get("narrative") or res.get("summary") or res.get("strategy")
                or err or "") if isinstance(res, dict) else ""
        runs.append({"agent": name, "status": "error" if err else "done",
                     "summary": str(text)[:200], "result": res})
    return {"events": len(events), "agents": names, "runs": runs}



