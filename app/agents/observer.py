"""
观测 Agent

职责：把一堆原始事件整理成「结构化事实 + 一句话结论」。
原则：规则先做事实（可测、可复现），模型只负责把事实写成话。
"""
from __future__ import annotations

from ..models import EventRecord
from .base import AgentContext, BaseAgent
from .contracts import Evidence, Finding, Observation

# 阶段展示名
STAGE_LABEL = {
    "recon": "侦察",
    "brute_force": "暴力破解",
    "initial_access": "初始访问",
    "discovery": "环境发现",
    "credential_access": "凭据访问",
    "lateral": "横向移动",
    "collection": "数据收集",
    "execution": "命令执行",
    "evasion": "痕迹清理",
    "session": "会话",
    "unknown": "未识别",
}

# 攻击链顺序（用于还原路径）
CHAIN_ORDER = [
    "recon", "brute_force", "initial_access", "discovery",
    "credential_access", "lateral", "collection", "execution", "evasion",
]

# 这些阶段不进攻击链展示
SKIP_STAGES = {"session", "unknown"}

# 这些阶段不单独产出"发现"（纯握手噪声，价值低）
NO_FINDING_STAGES = {"recon"}


class ObserverAgent(BaseAgent):
    name = "observer"
    model = "fast"

    async def run(self, ctx: AgentContext) -> dict:
        by_stage = ctx.events_by_stage()

        # ---------- 1. 规则侧：阶段路径与计数 ----------
        counts = {k: len(v) for k, v in by_stage.items() if k not in SKIP_STAGES}
        stage_path = [s for s in CHAIN_ORDER if s in counts]

        # ---------- 2. 规则侧：关键发现（每阶段取最严重的 2 条）----------
        findings: list[Finding] = []
        for stage in stage_path:
            if stage in NO_FINDING_STAGES:
                continue
            items = sorted(by_stage[stage], key=lambda e: e.severity, reverse=True)
            # 同一命令去重
            seen: set[str] = set()
            picked: list[EventRecord] = []
            for e in items:
                key = e.command or e.event_type
                if key in seen:
                    continue
                seen.add(key)
                picked.append(e)
                if len(picked) >= 2:
                    break
            if not picked:
                continue

            top = picked[0]
            findings.append(
                Finding(
                    stage=stage,
                    title=self._title_for(stage, top),
                    detail=self._detail_for(stage, picked),
                    severity=max(int(e.severity) for e in picked),
                    evidence=[
                        Evidence(
                            event_id=e.id,
                            note=e.event_type,
                            command=(e.command or e.username or "")[:120],
                            severity=int(e.severity),
                        )
                        for e in picked
                    ],
                )
            )

        # ---------- 3. 规则侧：置信度 ----------
        confidence = self._confidence(ctx, counts, stage_path)

        # ---------- 4. 模型侧：把事实写成一句话 ----------
        draft = self._draft_narrative(ctx, stage_path, counts, findings)
        result = await ctx.llm.chat(
            messages=[
                {"role": "system", "content": "你是安全运营分析师。只根据给定事实写结论，不要编造。"},
                {"role": "user", "content": draft},
            ],
            model=None,
            temperature=0.2,
            max_tokens=300,
            fake_draft=self._fake_narrative(stage_path, counts, findings),
        )

        obs = Observation(
            session_id=ctx.session_id,
            stage_path=stage_path,
            stage_counts=counts,
            findings=findings,
            narrative=result.text.strip(),
            confidence=confidence,
            provider=result.provider,
            tokens=result.total_tokens,
        )
        return obs.model_dump(mode="json")

    # ------------------------------------------------------------------
    def _title_for(self, stage: str, e: EventRecord) -> str:
        label = STAGE_LABEL.get(stage, stage)
        if e.event_type == "auth_success":
            return f"{label}：使用 {e.username or '未知账号'} 登录成功"
        if e.event_type == "auth_failure":
            return f"{label}：出现登录失败"
        if stage == "credential_access":
            return f"{label}：读取凭据类文件"
        if stage == "collection":
            return f"{label}：数据打包/导出"
        if stage == "lateral":
            return f"{label}：尝试跳转其他主机"
        if stage == "evasion":
            return f"{label}：清理痕迹"
        if stage == "discovery":
            return f"{label}：探测系统与内网"
        return f"{label}：{e.event_type}"

    def _detail_for(self, stage: str, picked: list[EventRecord]) -> str:
        cmds = [e.command for e in picked if e.command]
        if cmds:
            return "；".join(f"`{c[:80]}`" for c in cmds[:2])
        return f"共 {len(picked)} 条相关事件"

    def _confidence(self, ctx: AgentContext, counts: dict[str, int], path: list[str]) -> float:
        """证据越完整，置信度越高；只有侦察事件则较低。"""
        if not ctx.events:
            return 0.0
        score = 0.45 + 0.06 * len(path)
        if counts.get("initial_access"):
            score += 0.15          # 有成功登录，事实基础强
        if counts.get("collection"):
            score += 0.08          # 有数据收集，危害明确
        if len(ctx.events) < 5:
            score -= 0.15          # 样本太少
        return round(max(0.05, min(0.95, score)), 2)

    def _draft_narrative(self, ctx: AgentContext, path, counts, findings) -> str:
        lines = [
            f"会话 {ctx.session_id}，共 {len(ctx.events)} 条事件。",
            f"攻击阶段顺序：{' → '.join(STAGE_LABEL.get(s, s) for s in path) or '未识别'}。",
            f"各阶段事件数：{counts}。",
        ]
        for f in findings[:5]:
            lines.append(f"- [{STAGE_LABEL.get(f.stage, f.stage)}] {f.title}｜{f.detail}")
        lines.append("请用两三句话总结这次攻击的性质与风险，不要罗列数据。")
        return "\n".join(lines)

    def _fake_narrative(self, path, counts, findings) -> str:
        """假模型返回的确定性结论：完全由事实拼出，不编造。"""
        if not path:
            return "本会话未发现明确的攻击阶段，证据不足，建议继续观察。"

        labels = " → ".join(STAGE_LABEL.get(s, s) for s in path)
        parts = [f"本次会话呈现「{labels}」的完整链路"]
        if counts.get("initial_access"):
            parts.append("已确认攻击者成功登录蜜罐")
        if counts.get("credential_access"):
            parts.append("期间尝试读取凭据文件")
        if counts.get("collection"):
            parts.append("并进行了数据打包导出，存在数据外泄意图")
        if counts.get("lateral"):
            parts.append("还尝试向其他主机跳转")
        if counts.get("evasion"):
            parts.append("最后清理了操作痕迹")

        risk = "高" if counts.get("collection") or counts.get("lateral") else "中"
        return "，".join(parts) + f"。整体风险评级：{risk}。建议按攻击链顺序核查对应资产。"
