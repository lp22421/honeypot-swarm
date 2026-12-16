"""
Agent 注册表：内置三 Agent（信息搜集 / 分析总结攻击链 / 最终攻击链式意图绘图）+ 用户自定义 Agent。

用途：
  · 配置页增删 / 启停 Agent
  · 每次下发时按勾选决定调用哪些 Agent
"""
from __future__ import annotations

import re
from sqlalchemy.orm import Session

from ..models import AgentDef

BUILTIN = [
    ("observer", "信息搜集 Agent", "收集流量中的命令、登录、文件与网络等事实，整理成可核验的结构化证据", "fast", 1),
    ("profiler", "分析总结攻击链 Agent", "分析并总结攻击链：意图判断、攻击者类型、风险等级、IOC 与处置建议", "strong", 2),
    ("designer", "最终攻击链式意图绘图 Agent", "把攻击链绘制成带意图标注的链路图，展示来源、阶段、关键证据与最终意图", "strong", 3),
]

# 旧版内置 Agent：已合并进分析总结攻击链 Agent，启动时移除
RETIRED_BUILTINS = ("critic", "intel")


def seed_builtins(db: Session) -> None:
    """写入 / 同步内置三 Agent（缺的补上；旧版 critic / intel 移除）。"""
    for key in RETIRED_BUILTINS:
        old = db.get(AgentDef, key)
        if old is not None and old.kind == "builtin":
            db.delete(old)
    for key, name, desc, model, sort in BUILTIN:
        a = db.get(AgentDef, key)
        if a is None:
            db.add(AgentDef(key=key, name=name, description=desc, kind="builtin",
                            model=model, enabled=1, sort=sort))
        elif a.kind == "builtin":
            # 内置角色升级：名字与描述跟随新版本，保留启用状态
            a.name = name
            a.description = desc
            a.model = model
            a.sort = sort
    db.commit()


def _slug(name: str, db: Session) -> str:
    s = re.sub(r"[^a-zA-Z0-9_]+", "_", name.strip().lower()).strip("_")
    if not s:
        s = "custom"
    base, i = s, 2
    while db.get(AgentDef, s) is not None:
        s = f"{base}_{i}"
        i += 1
    return s


def public(a: AgentDef) -> dict:
    return {
        "key": a.key, "name": a.name or a.key, "description": a.description,
        "kind": a.kind, "model": a.model, "enabled": bool(a.enabled),
        "sort": a.sort, "prompt": a.prompt,
    }


def list_agents(db: Session) -> list[dict]:
    rows = db.query(AgentDef).order_by(AgentDef.sort.asc(), AgentDef.key.asc()).all()
    return [public(a) for a in rows]


def enabled_keys(db: Session) -> list[str]:
    rows = (db.query(AgentDef)
            .filter(AgentDef.enabled == 1)
            .order_by(AgentDef.sort.asc(), AgentDef.key.asc()).all())
    return [a.key for a in rows]


def get(db: Session, key: str) -> AgentDef | None:
    return db.get(AgentDef, key)


def create(db: Session, name: str, description: str = "", prompt: str = "",
           model: str = "fast", task: str = "", key: str | None = None) -> AgentDef:
    key = _slug(key or name or task, db)
    max_sort = db.query(AgentDef).count() + 1
    a = AgentDef(key=key, name=(name or task).strip() or key, description=description,
                 kind="custom", prompt=prompt or f"你是安全分析助手，任务是：{task or name}",
                 model=model or "fast", enabled=1, sort=10 + max_sort)
    db.add(a)
    db.commit()
    db.refresh(a)
    return a


def update(db: Session, key: str, patch: dict) -> AgentDef | None:
    a = db.get(AgentDef, key)
    if a is None:
        return None
    for field in ("name", "description", "prompt", "model", "sort"):
        if field in patch and patch[field] is not None:
            setattr(a, field, patch[field])
    if "enabled" in patch and patch["enabled"] is not None:
        a.enabled = 1 if patch["enabled"] else 0
    db.commit()
    db.refresh(a)
    return a


def delete(db: Session, key: str) -> bool:
    """删除 Agent（内置与自定义都真实删除；可随时加回）。"""
    a = db.get(AgentDef, key)
    if a is None:
        return False
    db.delete(a)
    db.commit()
    return True


def restore_builtins(db: Session) -> list[str]:
    """把缺失的内置 Agent 补回来（已存在的保持现状），返回补回的 key。"""
    added: list[str] = []
    for key, name, desc, model, sort in BUILTIN:
        if db.get(AgentDef, key) is None:
            db.add(AgentDef(key=key, name=name, description=desc, kind="builtin",
                            model=model, enabled=1, sort=sort))
            added.append(key)
    db.commit()
    return added


