"""
LLM 运行时配置：存在数据库里，改完即时生效，不用重启容器。

优先级：数据库里的配置 > 环境变量（.env）默认值。
"""
from __future__ import annotations

import json
from copy import deepcopy

from sqlalchemy.orm import Session

from ..config import settings as env
from ..models import AppSetting

KEY = "llm"
AGENTS = ["observer", "profiler", "designer"]
DEFAULT_AGENT_MODELS = {
    "observer": "fast",
    "profiler": "strong",
    "designer": "strong",
}

# 进程内缓存（agent_models 等非 Settings 字段放这里）
_runtime: dict = {"agent_models": dict(DEFAULT_AGENT_MODELS)}


def defaults() -> dict:
    return {
        "provider": env.llm_provider,
        "base_url": env.llm_base_url,
        "api_key": env.llm_api_key,
        "model_fast": env.llm_model_fast,
        "model_strong": env.llm_model_strong,
        "timeout": env.llm_timeout,
        "retries": env.llm_max_retries,
        "agent_models": dict(DEFAULT_AGENT_MODELS),
    }


def load(db: Session) -> dict:
    """读数据库配置，缺的字段用环境变量补齐。"""
    cfg = defaults()
    row = db.get(AppSetting, KEY)
    if row and row.value:
        try:
            cfg.update(json.loads(row.value))
        except json.JSONDecodeError:
            pass
    am = cfg.get("agent_models") or {}
    merged = dict(DEFAULT_AGENT_MODELS)
    merged.update({k: v for k, v in am.items() if k in AGENTS and v})
    cfg["agent_models"] = merged
    return cfg


def save(db: Session, patch: dict) -> dict:
    """保存配置（api_key 为空或掩码则保持原值）。"""
    cfg = load(db)
    allowed = {"provider", "base_url", "model_fast", "model_strong",
               "timeout", "retries", "agent_models"}
    for k in allowed:
        if k in patch and patch[k] is not None:
            cfg[k] = patch[k]

    key = patch.get("api_key")
    if key is not None:
        key = str(key).strip()
        if key and not key.startswith("****") and "*" not in key:
            cfg["api_key"] = key

    am = cfg.get("agent_models") or {}
    fixed = dict(DEFAULT_AGENT_MODELS)
    for k, v in am.items():
        if k in AGENTS and v:
            fixed[k] = str(v)
    cfg["agent_models"] = fixed

    row = db.get(AppSetting, KEY)
    if row is None:
        db.add(AppSetting(key=KEY, value=json.dumps(cfg, ensure_ascii=False)))
    else:
        row.value = json.dumps(cfg, ensure_ascii=False)
    db.commit()
    return cfg


def apply(cfg: dict) -> None:
    """把配置应用到运行中的 Settings 与 LLM 客户端单例。"""
    from ..llm import client as llm_client

    env.llm_provider = cfg.get("provider", env.llm_provider)
    env.llm_base_url = cfg.get("base_url", env.llm_base_url)
    env.llm_api_key = cfg.get("api_key", env.llm_api_key)
    env.llm_model_fast = cfg.get("model_fast", env.llm_model_fast)
    env.llm_model_strong = cfg.get("model_strong", env.llm_model_strong)
    env.llm_timeout = float(cfg.get("timeout", env.llm_timeout))
    env.llm_max_retries = int(cfg.get("retries", env.llm_max_retries))
    _runtime["agent_models"] = dict(cfg.get("agent_models") or DEFAULT_AGENT_MODELS)
    llm_client.reset_llm()


def resolve(spec: str) -> str:
    """fast / strong / 具体模型名 → 实际模型名。"""
    if spec == "fast":
        return env.llm_model_fast
    if spec == "strong":
        return env.llm_model_strong
    return str(spec)


def model_for(agent: str) -> str:
    """某 Agent 应使用的模型名。"""
    return resolve(_runtime.get("agent_models", {}).get(agent, "fast"))


def agent_models() -> dict:
    return dict(_runtime.get("agent_models") or DEFAULT_AGENT_MODELS)


def masked(cfg: dict) -> str:
    key = cfg.get("api_key") or ""
    if not key:
        return ""
    if len(key) <= 8:
        return "****"
    return f"{key[:3]}****{key[-4:]}"


def public(cfg: dict) -> dict:
    """给前端的脱敏结构（不回传明文 Key）。"""
    return {
        "provider": cfg.get("provider"),
        "base_url": cfg.get("base_url"),
        "has_key": bool(cfg.get("api_key")),
        "api_key_masked": masked(cfg),
        "model_fast": cfg.get("model_fast"),
        "model_strong": cfg.get("model_strong"),
        "timeout": cfg.get("timeout"),
        "retries": cfg.get("retries"),
        "agent_models": dict(cfg.get("agent_models") or {}),
        "effective": {
            "provider": env.llm_provider,
            "enabled": env.llm_enabled,
            "base_url": env.llm_base_url,
        },
    }

