"""主会话对话：用户提问 → 模型回答（可带当前会话上下文）。"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..core.deps import require_viewer
from ..db import get_db
from ..llm.client import get_llm
from ..models import EventRecord, SessionRecord

router = APIRouter(tags=["chat"])


class ChatRequest(BaseModel):
    message: str
    session_id: int | None = None
    src_ip: str | None = None


@router.post("/chat", summary="主会话对话")
async def chat(payload: ChatRequest, db: Session = Depends(get_db),
               user=Depends(require_viewer)):
    message = (payload.message or "").strip()
    if not message:
        return {"reply": "请输入内容。", "provider": "system"}

    context = "当前还没有导入流量数据。"
    if payload.session_id:
        s = db.get(SessionRecord, payload.session_id)
        if s is not None:
            total = db.scalar(
                select(func.count()).select_from(EventRecord)
                .where(EventRecord.session_id == s.id)
            ) or 0
            context = f"当前主会话 #{s.id}「{s.name}」，共 {total} 条事件。"
            if payload.src_ip:
                from ..services import attackers as atk_svc
                items = {a["src_ip"]: a for a in atk_svc.list_attackers(db, s.id)}
                attacker = items.get(payload.src_ip)
                if attacker:
                    chain = " → ".join(c["label"] for c in attacker["chain"]) or "未识别到阶段"
                    context += (
                        f" 已导入的攻击者：{attacker['src_ip']}，"
                        f"判定为「{attacker['attack_label']}」，事件 {attacker['events']} 条，"
                        f"攻击链：{chain}。"
                    )

    res = await get_llm().chat(
        messages=[
            {"role": "system",
             "content": "你是蜜罐多Agent协作平台的安全分析助手。结合当前会话的数据回答问题；不确定就直说。"},
            {"role": "user", "content": f"{context}\n用户问题：{message}"},
        ],
        temperature=0.2, max_tokens=400,
        fake_draft="（假模型）已收到你的问题。当前未配置真实模型 API Key；"
                   "可在「Agent 配置」里填入 OpenAI 兼容接口，或先通过左下角 + 导入流量数据并下发 Agent 分析。",
    )
    return {"reply": res.text.strip(), "provider": res.provider}
