"""Agent 配置：LLM 接口（可接不同 OpenAI 兼容 API）。"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..core.deps import require_admin
from ..db import get_db
from ..llm.client import get_llm
from ..models import User
from ..services import llm_settings

router = APIRouter(prefix="/settings", tags=["settings"])


class LlmConfigIn(BaseModel):
    provider: str | None = None
    base_url: str | None = None
    api_key: str | None = None
    model_fast: str | None = None
    model_strong: str | None = None
    timeout: float | None = None
    retries: int | None = None
    agent_models: dict[str, str] | None = None


@router.get("/llm", summary="读取 LLM 配置（Key 脱敏）")
def get_cfg(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    return llm_settings.public(llm_settings.load(db))


@router.put("/llm", summary="保存 LLM 配置（即时生效）")
def put_cfg(payload: LlmConfigIn, db: Session = Depends(get_db),
            user: User = Depends(require_admin)):
    cfg = llm_settings.save(db, payload.model_dump(exclude_unset=True))
    llm_settings.apply(cfg)
    return llm_settings.public(cfg)


@router.post("/llm/test", summary="用当前配置测试一次调用")
async def test_cfg(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    cfg = llm_settings.load(db)
    llm_settings.apply(cfg)
    llm = get_llm()
    res = await llm.chat([{"role": "user", "content": "ping"}], max_tokens=8)
    return {
        "ok": res.ok,
        "provider": res.provider,
        "model": res.model,
        "latency_ms": res.latency_ms,
        "error": res.error or None,
        "text": (res.text or "")[:120],
    }
