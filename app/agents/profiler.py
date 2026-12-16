"""
画像 Agent

职责：回答「他是谁、想干什么、下一步会做什么」。
输入：观测 Agent 的 Observation（结构化事实）+ 原始事件（取时序与指纹）
输出：Profile（意图 / 技能 / 攻击者类型 / 下一步预测 / 信号明细）

设计原则与观测 Agent 一致：规则算证据，模型只负责措辞。
"""
from __future__ import annotations

import json
import statistics
from datetime import datetime

from ..models import EventRecord
from .base import AgentContext, BaseAgent
from .contracts import Evidence, Profile

INTENT_LABEL = {
    "reconnaissance": "仅侦察",
    "brute_force": "口令爆破",
    "credential_harvest": "凭据窃取",
    "lateral_movement": "横向移动",
    "data_theft": "数据窃取",
    "unknown": "未判定",
}

SKILL_LABEL = {"low": "低", "mid": "中", "high": "高", "unknown": "未知"}
TYPE_LABEL = {"scripted": "自动化脚本", "human": "人工操作", "apt": "疑似 APT", "unknown": "未判定"}

# 这些客户端字符串基本可以断定是脚本
_SCRIPT_CLIENTS = ("paramiko", "libssh", "python", "go-ssh", "golang", "asyncssh", "ruby", "ssh-2.0-go")


class ProfilerAgent(BaseAgent):
    name = "profiler"
    model = "strong"

    async def run(self, ctx: AgentContext, observation: dict | None = None) -> dict:
        obs = observation or {}
        stage_path: list[str] = obs.get("stage_path") or []
        counts: dict[str, int] = obs.get("stage_counts") or {}

        # 一个会话里可能混着多个攻击者会话（不同 session_key / IP）。
        # 画像必须按会话分组，否则信号会被稀释。
        primary_key, primary_events, session_count = self._pick_primary(ctx.events)

        # ---------- 1. 意图 ----------
        intent = self._infer_intent(stage_path, counts)

        # ---------- 2. 技能 ----------
        skill, skill_reason = self._infer_skill(stage_path, counts, primary_events)

        # ---------- 3. 攻击者类型（脚本 vs 人工）----------
        attacker_type, signals = self._infer_type(primary_events, stage_path)
        # 具体家族（fastjson 等）由工具/脚本发起，类型直接记为 scripted
        from ..services.families import describe as describe_family
        fam = describe_family(ctx.events)
        if fam and fam[0] == "fastjson":
            attacker_type = "scripted"
            signals["family"] = fam[0]
        signals["sessions"] = float(session_count)
        signals["primary_src_ip"] = self._src_ip(primary_events)

        # ---------- 4. 下一步预测 ----------
        predicted = self._predict_next(stage_path, counts)

        # ---------- 5. 置信度与证据 ----------
        confidence, evidence = self._confidence(primary_events, stage_path, signals, attacker_type)

        # ---------- 6. 措辞 ----------
        draft = self._draft(ctx, intent, skill, attacker_type, predicted, signals)
        res = await ctx.llm.chat(
            messages=[
                {"role": "system", "content": "你是威胁情报分析师。只根据给定信号判断，不要编造。"},
                {"role": "user", "content": draft},
            ],
            temperature=0.2,
            max_tokens=300,
            fake_draft=self._fake(ctx, intent, skill, attacker_type, predicted),
        )

        profile = Profile(
            session_id=ctx.session_id,
            intent=intent,
            intent_label=INTENT_LABEL.get(intent, intent),
            skill_level=skill,
            attacker_type=attacker_type,
            attacker_type_label=TYPE_LABEL.get(attacker_type, attacker_type),
            predicted_next=predicted,
            confidence=confidence,
            signals=signals,
            narrative=res.text.strip(),
            evidence=evidence,
            provider=res.provider,
            tokens=res.total_tokens,
        )
        profile_data = profile.model_dump(mode="json")

        # 分析总结攻击链：把画像、复核与情报合并成一个 Agent 的输出。
        # 复核 / 情报只作为内部步骤，不再单独暴露成 Agent 页签。
        try:
            from .critic import CriticAgent
            verdict = await CriticAgent().run(ctx, observation=obs, profile=profile_data)
        except Exception:  # noqa: BLE001
            verdict = {}
        try:
            from .intel import IntelAgent
            intel = await IntelAgent().run(ctx, observation=obs, profile=profile_data,
                                           verdict=verdict)
        except Exception:  # noqa: BLE001
            intel = {}

        chain_summary = self._chain_summary(obs)
        narrative = "\n\n".join(
            part for part in (
                chain_summary,
                res.text.strip(),
                str(intel.get("summary") or "").strip(),
            ) if part
        )
        # 攻击手段识别 + 通俗原理（给「分析总结攻击链」一个明确结论）
        from ..services.attack_techniques import identify as identify_attack
        attack = identify_attack(ctx.events, obs)
        merged = {
            **profile_data,
            **attack,
            "chain_summary": chain_summary,
            "summary": intel.get("summary") or "",
            "risk_level": intel.get("risk_level") or "low",
            "risk_label": intel.get("risk_label") or "低",
            "iocs": intel.get("iocs") or [],
            "ttps": intel.get("ttps") or [],
            "actions": intel.get("actions") or [],
            "verdict": verdict.get("verdict") or "pass",
            "issues": verdict.get("issues") or [],
            "original_confidence": verdict.get("original_confidence", confidence),
            "adjusted_confidence": verdict.get("adjusted_confidence", confidence),
            "confidence": verdict.get("adjusted_confidence", confidence),
            "profile_narrative": res.text.strip(),
            "narrative": narrative,
            "tokens": (int(res.total_tokens or 0) + int(verdict.get("tokens") or 0)
                       + int(intel.get("tokens") or 0)),
        }
        return merged

    @staticmethod
    def _chain_summary(obs: dict) -> str:
        from .observer import STAGE_LABEL
        path: list[str] = obs.get("stage_path") or []
        counts: dict[str, int] = obs.get("stage_counts") or {}
        if not path:
            return "攻击链：未识别到明确阶段。"
        labels = [STAGE_LABEL.get(s, s) for s in path]
        total = sum(int(counts.get(s, 0) or 0) for s in path)
        return f"攻击链：{' → '.join(labels)}（共 {total} 条阶段事件）。"

    # ------------------------------------------------------------------
    def _infer_intent(self, path: list[str], counts: dict[str, int]) -> str:
        if counts.get("collection"):
            return "data_theft"
        if counts.get("lateral"):
            return "lateral_movement"
        if counts.get("credential_access"):
            return "credential_harvest"
        if counts.get("brute_force") or counts.get("initial_access"):
            return "brute_force"
        if counts.get("recon") or counts.get("discovery"):
            return "reconnaissance"
        return "unknown"

    def _infer_skill(self, path, counts, events) -> tuple[str, str]:
        if counts.get("collection") or (counts.get("lateral") and counts.get("credential_access")):
            return "high", "完成凭据获取并推进到横向/收集阶段"
        if counts.get("initial_access") and counts.get("discovery"):
            return "mid", "成功登录并做了系统侦察"
        if counts.get("brute_force"):
            return "low", "停留在爆破阶段"
        return "unknown", "证据不足"

    def _infer_type(self, events: list[EventRecord], path) -> tuple[str, dict[str, float | str]]:
        """用四类信号判断是脚本还是人工。"""
        signals: dict[str, float | str] = {}
        score = 0.0

        # 信号 1：客户端指纹
        client = self._client_banner(events)
        signals["client"] = client or "unknown"
        if client and any(k in client.lower() for k in _SCRIPT_CLIENTS):
            # 客户端指纹是自动化工具的直接证据，单独即可定案
            score += 3.0
            signals["client_scripted"] = 1.0

        # 信号 2：命令间隔的离散程度
        intervals = self._command_intervals(events)
        if len(intervals) >= 3:
            mean = statistics.fmean(intervals)
            cv = statistics.pstdev(intervals) / mean if mean > 0 else 0.0
            signals["interval_mean_s"] = round(mean, 2)
            signals["interval_cv"] = round(cv, 2)
            # 只有「又快又机械」才算自动化节奏；
            # 几十分钟里的偶然均匀分布不能当证据
            if cv < 0.35 and mean < 5:
                score += 2.0          # 机械间隔
                signals["regular_timing"] = 1.0
            if mean < 1.5:
                score += 1.0
                signals["fast_typing"] = 1.0

        # 信号 3：命令重复率
        cmds = [e.command for e in events if e.command]
        if cmds:
            uniq_ratio = len(set(cmds)) / len(cmds)
            signals["unique_cmd_ratio"] = round(uniq_ratio, 2)
            if len(cmds) >= 6 and uniq_ratio < 0.55:
                score += 1.0
                signals["repetitive"] = 1.0

        # 信号 4：是否有打错字/回退（人工特征）
        typo = any(("\b" in (e.command or "")) or ("^\b" in (e.command or "")) for e in events)
        signals["typo_seen"] = 1.0 if typo else 0.0
        if typo:
            score -= 1.0

        signals["script_score"] = round(score, 1)

        if score >= 3:
            return "scripted", signals
        if score <= 1 and cmds:
            return "human", signals
        return "unknown", signals

    def _predict_next(self, path: list[str], counts: dict[str, int]) -> list[str]:
        nxt: list[str] = []
        if counts.get("credential_access") and not counts.get("lateral"):
            nxt.append("使用窃取的凭据尝试横向登录")
        if counts.get("lateral") and not counts.get("collection"):
            nxt.append("在目标主机上收集数据（数据库/备份）")
        if counts.get("collection"):
            nxt.append("将数据打包外传（C2 或网盘）")
            nxt.append("清理日志与命令历史")
        if counts.get("evasion"):
            nxt.append("结束会话，可能更换 IP 再次尝试")
        if not nxt:
            nxt.append("继续扫描与探测，寻找可用入口")
        return nxt[:3]

    def _confidence(self, events, path, signals, attacker_type) -> tuple[float, list[Evidence]]:
        score = 0.4 + 0.08 * len(path)
        if attacker_type != "unknown":
            score += 0.2
        if signals.get("client_scripted"):
            score += 0.1
        if len(events) < 5:
            score -= 0.15
        score = round(max(0.05, min(0.95, score)), 2)

        # 证据：客户端指纹 + 最严重的三条命令
        evidence: list[Evidence] = []
        for e in events:
            if e.event_type == "client_fingerprint" and e.raw:
                evidence.append(Evidence(event_id=e.id, note="client_fingerprint",
                                         command=self._client_banner([e])[:80], severity=e.severity))
                break
        top = sorted([e for e in events if e.command], key=lambda x: x.severity, reverse=True)[:3]
        for e in top:
            evidence.append(Evidence(event_id=e.id, note=e.stage,
                                     command=(e.command or "")[:80], severity=e.severity))
        return score, evidence

    # ------------------------------------------------------------------
    @staticmethod
    def _pick_primary(events: list[EventRecord]) -> tuple[str, list[EventRecord], int]:
        """按 session_key 分组，选出"最可疑"的那个会话作为画像对象。

        选择依据：该会话所有事件的严重度之和（其次看事件条数）。
        """
        groups: dict[str, list[EventRecord]] = {}
        for e in events:
            groups.setdefault(e.session_key or "_", []).append(e)

        if not groups:
            return "_", [], 0

        def weight(item):
            key, evs = item
            return (sum(x.severity for x in evs), len(evs))

        key, evs = max(groups.items(), key=weight)
        return key, evs, len(groups)

    @staticmethod
    def _src_ip(events: list[EventRecord]) -> str:
        for e in events:
            if e.src_ip:
                return e.src_ip
        return "unknown"

    @staticmethod
    def _client_banner(events: list[EventRecord]) -> str:
        for e in events:
            if e.event_type != "client_fingerprint" or not e.raw:
                continue
            try:
                rec = json.loads(e.raw)
            except json.JSONDecodeError:
                continue
            ver = rec.get("version") or ""
            if ver:
                return str(ver)
        return ""

    @staticmethod
    def _command_intervals(events: list[EventRecord]) -> list[float]:
        """同一会话内相邻命令的秒级间隔。"""
        by_session: dict[str, list[datetime]] = {}
        for e in events:
            if e.event_type == "command" and e.ts:
                by_session.setdefault(e.session_key or "_", []).append(e.ts)
        out: list[float] = []
        for times in by_session.values():
            times.sort()
            for a, b in zip(times, times[1:]):
                delta = (b - a).total_seconds()
                if 0 <= delta < 600:
                    out.append(delta)
        return out

    def _draft(self, ctx, intent, skill, attacker_type, predicted, signals) -> str:
        return (
            f"已知信号：{json.dumps(signals, ensure_ascii=False)}\n"
            f"推断意图：{INTENT_LABEL[intent]}；技能：{SKILL_LABEL[skill]}；"
            f"操作者类型：{TYPE_LABEL[attacker_type]}。\n"
            f"预测下一步：{'；'.join(predicted)}。\n"
            "请用两三句话给出攻击者画像与处置建议。"
        )

    def _fake(self, ctx, intent, skill, attacker_type, predicted) -> str:
        t = TYPE_LABEL[attacker_type]
        s = SKILL_LABEL[skill]
        i = INTENT_LABEL[intent]
        return (
            f"该攻击者表现为{t}，技术水平{s}，主要意图为{i}。"
            f"预测其下一步：{'；'.join(predicted)}。"
            "建议优先封禁来源 IP，并核查凭据是否已被利用。"
        )


