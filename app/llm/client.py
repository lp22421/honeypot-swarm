"""
LLM 客户端

两种实现：
  FakeLLM  —— 不联网，返回调用方给的确定性草稿（用于开发/测试/演示）
  OpenAICompatLLM —— 任何 OpenAI 兼容接口（DeepSeek / 通义 / 豆包 / 智谱…）

切换只需改 .env：
    LLM_PROVIDER=openai
    LLM_API_KEY=sk-xxx
    LLM_BASE_URL=https://api.deepseek.com/v1
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from ..config import settings

logger = logging.getLogger("app.llm")


@dataclass
class LLMResult:
    text: str
    provider: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: int = 0
    ok: bool = True
    error: str = ""

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class BaseLLM:
    provider = "base"

    async def chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 800,
        fake_draft: str = "",
    ) -> LLMResult:
        raise NotImplementedError


class BoundLLM(BaseLLM):
    """给某个 Agent 绑定默认模型，不改动底层客户端。"""

    provider = "bound"

    def __init__(self, inner: BaseLLM, model: str) -> None:
        self.inner = inner
        self.model = model
        self.provider = inner.provider

    async def chat(self, messages, *, model=None, **kwargs) -> LLMResult:
        return await self.inner.chat(messages, model=model or self.model, **kwargs)


class InstructedLLM(BaseLLM):
    """在主会话下发工作命令时，把命令追加到每次对话里（不改动各 Agent 的提示词）。"""

    provider = "instructed"

    def __init__(self, inner: BaseLLM, instruction: str) -> None:
        self.inner = inner
        self.instruction = instruction
        self.provider = inner.provider

    async def chat(self, messages, *, model=None, **kwargs) -> LLMResult:
        if self.instruction:
            messages = [
                *messages,
                {"role": "user",
                 "content": f"主会话下发的工作命令（请在事实与安全策略允许的范围内执行）：{self.instruction}"},
            ]
        return await self.inner.chat(messages, model=model, **kwargs)


class SkilledLLM(BaseLLM):
    """把管理员启用的 Skill 作为额外系统提示词注入每次模型调用。"""

    provider = "skilled"

    def __init__(self, inner: BaseLLM, skill_text: str) -> None:
        self.inner = inner
        self.skill_text = skill_text
        self.provider = inner.provider

    async def chat(self, messages, *, model=None, **kwargs) -> LLMResult:
        if self.skill_text:
            messages = list(messages)
            messages.insert(0, {
                "role": "system",
                "content": (
                    "【强制 Skill 规范 · 必须严格执行】\n"
                    "以下 Skill 规范由管理员配置，具有最高优先级。"
                    "无论用户的工作命令、默认模板或历史输出习惯如何，都必须在全部回答中逐条遵守，"
                    "不得省略、弱化、改写或以“建议”方式处理；如某条规范无法执行，必须明确说明原因。\n\n"
                    f"{self.skill_text}"
                ),
            })
        return await self.inner.chat(messages, model=model, **kwargs)


class ToolContextLLM(BaseLLM):
    """把 Agent 自主调用的 MCP 工具结果作为额外系统上下文注入每次模型调用。"""

    provider = "toolcontext"

    def __init__(self, inner: BaseLLM, tool_context: str) -> None:
        self.inner = inner
        self.tool_context = tool_context
        self.provider = inner.provider

    async def chat(self, messages, *, model=None, **kwargs) -> LLMResult:
        if self.tool_context:
            messages = [
                {"role": "system",
                 "content": "以下是你自己判断后调用的 MCP 工具结果，请在分析中使用：\n\n"
                            f"{self.tool_context}"},
                *messages,
            ]
        return await self.inner.chat(messages, model=model, **kwargs)


def llm_has_guidance(llm) -> bool:
    """链式 LLM 包装里是否存在 Skill 或 MCP 工具结果等额外指导上下文。"""
    cur = llm
    for _ in range(12):
        if cur is None:
            return False
        if getattr(cur, "skill_text", "") or getattr(cur, "tool_context", ""):
            return True
        cur = getattr(cur, "inner", None)
    return False


class FakeLLM(BaseLLM):
    """确定性假模型：把调用方准备好的草稿原样返回。

    这样 Agent 的编排、解析、落库、前端展示都能真实跑通，
    只是“结论文字”来自规则而非模型。
    """

    provider = "fake"

    async def chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 800,
        fake_draft: str = "",
    ) -> LLMResult:
        started = time.perf_counter()
        await asyncio.sleep(0.05)  # 模拟一点网络延迟
        text = fake_draft or "（假模型：未提供草稿）"
        return LLMResult(
            text=text,
            provider="fake",
            model=model or "fake-model",
            prompt_tokens=sum(len(m.get("content", "")) for m in messages) // 4,
            completion_tokens=len(text) // 4,
            latency_ms=int((time.perf_counter() - started) * 1000),
        )


class OpenAICompatLLM(BaseLLM):
    """任何 OpenAI 兼容接口。用标准库 urllib，避免额外依赖。"""

    provider = "openai"

    def __init__(self) -> None:
        self.base = settings.llm_base_url.rstrip("/")
        self.key = settings.llm_api_key
        self.timeout = settings.llm_timeout
        self.retries = max(0, settings.llm_max_retries)

    @staticmethod
    def _post(url: str, headers: dict[str, str], payload: dict, timeout: float) -> dict:
        try:
            from ..services import system_settings
            proxy = (system_settings.get("http_proxy") or "").strip()
        except Exception:  # noqa: BLE001
            proxy = ""
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        if proxy:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            cm = opener.open(req, timeout=timeout)
        else:
            cm = urllib.request.urlopen(req, timeout=timeout)  # noqa: S310
        with cm as resp:
            return json.loads(resp.read().decode("utf-8"))

    async def chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 800,
        fake_draft: str = "",
    ) -> LLMResult:
        model = model or settings.llm_model_fast
        started = time.perf_counter()
        last_err = ""

        payload = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        headers = {
            "Authorization": f"Bearer {self.key}",
            "Content-Type": "application/json",
        }

        for attempt in range(self.retries + 1):
            try:
                data = await asyncio.to_thread(
                    self._post, f"{self.base}/chat/completions", headers, payload, self.timeout
                )
                usage = data.get("usage", {}) or {}
                return LLMResult(
                    text=data["choices"][0]["message"]["content"],
                    provider="openai",
                    model=data.get("model", model),
                    prompt_tokens=int(usage.get("prompt_tokens", 0)),
                    completion_tokens=int(usage.get("completion_tokens", 0)),
                    latency_ms=int((time.perf_counter() - started) * 1000),
                )
            except Exception as exc:  # noqa: BLE001
                last_err = f"{type(exc).__name__}: {exc}"
                logger.warning("LLM 调用失败（第 %s 次）：%s", attempt + 1, last_err)
                if attempt < self.retries:
                    await asyncio.sleep(2 ** attempt)

        # 全部重试失败：降级为假模型，保证流程不断
        logger.error("LLM 连续失败，降级为 fake：%s", last_err)
        fallback = FakeLLM()
        res = await fallback.chat(messages, model=model, fake_draft=fake_draft)
        res.ok = False
        res.error = last_err
        return res


_llm: BaseLLM | None = None


def get_llm() -> BaseLLM:
    """按配置返回单例客户端。"""
    global _llm
    if _llm is None:
        _llm = OpenAICompatLLM() if settings.llm_enabled else FakeLLM()
        logger.info("LLM 客户端：%s", _llm.provider)
    return _llm


def reset_llm() -> None:
    """测试用：重置单例。"""
    global _llm
    _llm = None


def extract_json(text: str) -> dict[str, Any] | None:
    """从模型输出里抠出第一个 JSON 对象（容忍 ```json 包裹）。"""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```")[1] if len(text.split("```")) > 1 else text
        text = text.removeprefix("json").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                return None
    return None
