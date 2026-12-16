"""
校验 Agent（Critic）

职责：对上游结论挑刺——结论有没有证据、预测有没有超出证据、置信度是否虚高。
它是"生成者不当自己裁判"这条原则的落点。

输入：Observation + Profile + 原始事件
输出：Verdict（pass / warn / reject + 问题清单 + 修正后的置信度）
"""
from __future__ import annotations

from ..models import EventRecord
from .base import AgentContext, BaseAgent
from .contracts import CriticIssue, Verdict


class CriticAgent(BaseAgent):
    name = "critic"
    model = "mid"

    async def run(self, ctx: AgentContext, observation: dict | None = None,
                  profile: dict | None = None) -> dict:
        obs = observation or {}
        prof = profile or {}
        counts: dict[str, int] = obs.get("stage_counts") or {}
        findings: list[dict] = obs.get("findings") or []

        issues: list[CriticIssue] = []

        # ---------- 1. 意图是否有证据支撑 ----------
        intent = prof.get("intent", "unknown")
        issues += self._check_intent(intent, counts, findings)

        # ---------- 2. 高置信度是否虚高 ----------
        conf = float(prof.get("confidence") or 0.0)
        evidence_count = len(prof.get("evidence") or [])
        if conf >= 0.8 and evidence_count <= 1:
            issues.append(CriticIssue(
                code="CONFIDENCE_OVERCLAIM",
                level="warn",
                message=f"置信度 {conf} 但仅有 {evidence_count} 条证据支撑",
            ))

        # ---------- 3. 预测是否超出证据范围 ----------
        issues += self._check_prediction(prof.get("predicted_next") or [], counts)

        # ---------- 4. 攻击链是否缺环 ----------
        issues += self._check_chain(counts)

        # ---------- 5. 样本量与多会话 ----------
        issues += self._check_sample(ctx.events, prof.get("signals") or {})

        # ---------- 6. 时间线一致性 ----------
        issues += self._check_timeline(ctx.events, counts)

        # ---------- 汇总 ----------
        critical = sum(1 for i in issues if i.level == "critical")
        warns = sum(1 for i in issues if i.level == "warn")

        if critical >= 1 or warns >= 3:
            verdict = "reject"
        elif warns >= 1:
            verdict = "warn"
        else:
            verdict = "pass"

        adjusted = round(max(0.2, conf - 0.1 * warns - 0.25 * critical), 2)

        draft = self._draft(verdict, issues, conf, adjusted)
        res = await ctx.llm.chat(
            messages=[
                {"role": "system", "content": "你是独立复核人。指出结论中站不住脚的地方，不要客套。"},
                {"role": "user", "content": draft},
            ],
            temperature=0.1,
            max_tokens=250,
            fake_draft=self._fake(verdict, issues, adjusted),
        )

        out = Verdict(
            session_id=ctx.session_id,
            verdict=verdict,
            issues=issues,
            original_confidence=conf,
            adjusted_confidence=adjusted,
            narrative=res.text.strip(),
            provider=res.provider,
            tokens=res.total_tokens,
        )
        return out.model_dump(mode="json")

    # ------------------------------------------------------------------
    def _check_intent(self, intent: str, counts: dict[str, int],
                      findings: list[dict]) -> list[CriticIssue]:
        out: list[CriticIssue] = []
        need = {
            "data_theft": "collection",
            "lateral_movement": "lateral",
            "credential_harvest": "credential_access",
        }
        stage = need.get(intent)
        if stage and not counts.get(stage):
            out.append(CriticIssue(
                code="INTENT_UNSUPPORTED",
                level="critical",
                message=f"判定为「{intent}」，但缺少 {stage} 阶段的证据",
            ))
        if intent == "data_theft" and not counts.get("credential_access"):
            out.append(CriticIssue(
                code="CHAIN_GAP",
                level="warn",
                message="数据窃取通常需要先拿到凭据，但未发现凭据访问阶段",
            ))
        return out

    def _check_prediction(self, predicted: list[str], counts: dict[str, int]) -> list[CriticIssue]:
        out: list[CriticIssue] = []
        text = " ".join(predicted)
        if "横向" in text and not counts.get("credential_access"):
            out.append(CriticIssue(
                code="PREDICTION_OVERREACH",
                level="warn",
                message="预测会横向移动，但当前没有任何凭据访问证据",
            ))
        if "外传" in text and not counts.get("collection"):
            out.append(CriticIssue(
                code="PREDICTION_OVERREACH",
                level="warn",
                message="预测会外传数据，但当前没有数据收集证据",
            ))
        return out

    def _check_chain(self, counts: dict[str, int]) -> list[CriticIssue]:
        out: list[CriticIssue] = []
        if counts.get("collection") and not counts.get("initial_access"):
            out.append(CriticIssue(
                code="CHAIN_GAP",
                level="critical",
                message="出现数据收集，但没有初始访问证据，攻击链不完整",
            ))
        if counts.get("lateral") and not counts.get("initial_access"):
            out.append(CriticIssue(
                code="CHAIN_GAP",
                level="warn",
                message="出现横向移动，但缺少初始访问证据",
            ))
        return out

    def _check_sample(self, events: list[EventRecord], signals: dict) -> list[CriticIssue]:
        out: list[CriticIssue] = []
        if len(events) < 5:
            out.append(CriticIssue(
                code="INSUFFICIENT_SAMPLE",
                level="warn",
                message=f"仅 {len(events)} 条事件，样本不足以支撑画像",
            ))
        sessions = signals.get("sessions")
        if isinstance(sessions, (int, float)) and sessions > 1:
            out.append(CriticIssue(
                code="MULTI_SESSION",
                level="info",
                message=f"该会话混有 {int(sessions)} 个攻击者会话，画像已按最可疑会话归并",
            ))
        return out

    def _check_timeline(self, events: list[EventRecord], counts: dict[str, int]) -> list[CriticIssue]:
        """取证顺序：登录成功应早于数据收集。"""
        out: list[CriticIssue] = []
        login_ts = next((e.ts for e in events if e.event_type == "auth_success" and e.ts), None)
        collect_ts = next((e.ts for e in events if e.stage == "collection" and e.ts), None)
        if login_ts and collect_ts and collect_ts < login_ts:
            out.append(CriticIssue(
                code="TIMELINE_ANOMALY",
                level="warn",
                message="数据收集早于登录成功，时间线异常",
            ))
        return out

    # ------------------------------------------------------------------
    def _draft(self, verdict, issues, conf, adjusted) -> str:
        lines = [f"上游置信度 {conf}，复核后调整为 {adjusted}。"]
        for i in issues:
            lines.append(f"- [{i.level}] {i.message}")
        lines.append("请用一两句话给出复核结论与建议。")
        return "\n".join(lines)

    def _fake(self, verdict, issues, adjusted) -> str:
        if verdict == "pass":
            return "复核通过：结论与证据一致，置信度维持。" 
        top = "；".join(i.message for i in issues[:2])
        tail = "建议人工复核后再据此采取处置动作。" if verdict == "reject" else "建议按提示补充证据。"
        return f"复核未完全通过：{top}。修正后置信度 {adjusted}。{tail}"
