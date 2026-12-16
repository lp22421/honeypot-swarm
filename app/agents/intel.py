"""
情报 Agent

职责：会话收尾，把前面三个 Agent 的结论压缩成一份可交付的报告：
  · 一句话摘要与风险等级
  · 攻击者画像
  · IOC 清单
  · ATT&CK 技术点
  · 按优先级排序的处置建议

输入：Observation + Profile + Verdict + 原始事件
"""
from __future__ import annotations

import re

from ..models import EventRecord
from .base import AgentContext, BaseAgent
from .contracts import DefenseAction, IOC, IntelReport, TTP

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s'\"<>]+")
FILE_RE = re.compile(r"(/[\w./-]*(?:\.env|id_rsa|id_dsa|credentials|database\.yml|\.aws|shadow|\.sql))")

# 阶段 -> ATT&CK 技术点
STAGE_TTP: dict[str, tuple[str, str]] = {
    "recon": ("T1595", "主动扫描"),
    "brute_force": ("T1110", "暴力破解"),
    "initial_access": ("T1078", "有效账户"),
    "discovery": ("T1082", "系统信息发现"),
    "credential_access": ("T1552", "未受保护的凭据"),
    "lateral": ("T1021", "远程服务利用"),
    "collection": ("T1005", "本地数据收集"),
    "evasion": ("T1070", "清除痕迹"),
}

RISK_LABEL = {"high": "高", "medium": "中", "low": "低", "review": "待复核"}


class IntelAgent(BaseAgent):
    name = "intel"
    model = "strong"

    async def run(self, ctx: AgentContext, observation: dict | None = None,
                  profile: dict | None = None, verdict: dict | None = None) -> dict:
        obs = observation or {}
        prof = profile or {}
        ver = verdict or {}
        counts: dict[str, int] = obs.get("stage_counts") or {}

        risk = self._risk(prof, ver, counts)
        iocs = self._extract_iocs(ctx.events, obs)
        ttps = self._ttps(obs.get("stage_path") or [])
        actions = self._actions(prof, ver, counts, risk)

        # 攻击家族识别（fastjson 等）：提升风险并追加专用处置建议
        from ..services import families as fam_mod
        fam = fam_mod.describe(ctx.events)
        if fam:
            if fam[0] == "fastjson":
                risk = "high"
                ip = next((e.src_ip for e in ctx.events if e.src_ip), "unknown")
                extra = [
                    DefenseAction(priority=a["priority"], action=a["action"], reason=a["reason"])
                    for a in fam_mod.fastjson_actions(ip)
                ]
                actions = (extra + actions)[:8]
        attacker = {
            "type": prof.get("attacker_type", "unknown"),
            "type_label": prof.get("attacker_type_label", "未判定"),
            "skill": prof.get("skill_level", "unknown"),
            "intent": prof.get("intent", "unknown"),
            "intent_label": prof.get("intent_label", "未判定"),
        }

        draft = self._draft(risk, attacker, iocs, ttps, actions, ver)
        res = await ctx.llm.chat(
            messages=[
                {"role": "system", "content": "你是安全响应负责人。写一段可直接交给客户看的处置摘要。"},
                {"role": "user", "content": draft},
            ],
            temperature=0.2,
            max_tokens=350,
            fake_draft=self._fake(risk, attacker, counts, ver),
        )

        report = IntelReport(
            session_id=ctx.session_id,
            risk_level=risk,
            risk_label=RISK_LABEL[risk],
            summary=res.text.strip(),
            attacker=attacker,
            iocs=iocs,
            ttps=ttps,
            actions=actions,
            confidence=round(min(0.95, float(prof.get("confidence") or 0.5)
                                 * (0.6 if ver.get("verdict") == "reject" else 1.0)), 2),
            narrative=res.text.strip(),
            provider=res.provider,
            tokens=res.total_tokens,
        )
        return report.model_dump(mode="json")

    # ------------------------------------------------------------------
    def _risk(self, prof: dict, ver: dict, counts: dict) -> str:
        if ver.get("verdict") == "reject":
            return "review"
        if counts.get("collection") or counts.get("lateral"):
            return "high"
        if counts.get("initial_access") or counts.get("credential_access"):
            return "medium"
        return "low"

    def _extract_iocs(self, events: list[EventRecord], obs: dict) -> list[IOC]:
        seen: set[tuple[str, str]] = set()
        out: list[IOC] = []

        def add(t: str, v: str, note: str = "") -> None:
            v = v.strip().rstrip(".,);")
            if not v or (t, v) in seen:
                return
            seen.add((t, v))
            out.append(IOC(type=t, value=v, note=note))

        for e in events:
            if e.src_ip:
                add("ip", e.src_ip, "来源 IP")
            if e.username:
                add("username", e.username, "尝试的账号")
            cmd = e.command or ""
            if not cmd:
                continue
            for url in URL_RE.findall(cmd):
                add("url", url, "命令中出现的外链")
            for ip_ in IP_RE.findall(cmd):
                if ip_ != e.src_ip:
                    add("ip", ip_, "命令中出现的 IP")
            for fp in FILE_RE.findall(cmd):
                add("file", fp, "被访问的敏感文件")

        return out[:20]

    def _ttps(self, path: list[str]) -> list[TTP]:
        out: list[TTP] = []
        for stage in path:
            hit = STAGE_TTP.get(stage)
            if hit:
                out.append(TTP(id=hit[0], name=hit[1], stage=stage))
        return out

    def _actions(self, prof: dict, ver: dict, counts: dict, risk: str) -> list[DefenseAction]:
        acts: list[DefenseAction] = []

        if ver.get("verdict") in ("reject", "warn"):
            acts.append(DefenseAction(
                priority=1,
                action="人工复核结论后再执行处置",
                reason=f"校验未通过：{ver.get('verdict')}",
            ))

        if counts.get("brute_force") or counts.get("initial_access"):
            acts.append(DefenseAction(
                priority=1,
                action="封禁来源 IP，并禁用 root 远程登录 / 启用 MFA",
                reason="存在暴力破解与成功登录",
            ))
        if counts.get("credential_access"):
            acts.append(DefenseAction(
                priority=1,
                action="轮换蜜罐中暴露的凭据，核查真实环境是否有同款密钥",
                reason="攻击者读取了凭据类文件",
            ))
        if counts.get("collection"):
            acts.append(DefenseAction(
                priority=2,
                action="审计数据库导出行为，确认是否有真实数据外泄",
                reason="出现数据打包/导出操作",
            ))
        if counts.get("lateral"):
            acts.append(DefenseAction(
                priority=2,
                action="排查内网横向痕迹，隔离可疑主机",
                reason="存在横向移动尝试",
            ))
        if counts.get("discovery"):
            acts.append(DefenseAction(
                priority=3,
                action="收敛暴露面：关闭不必要的端口与服务",
                reason="攻击者进行了系统与服务探测",
            ))
        if counts.get("evasion"):
            acts.append(DefenseAction(
                priority=3,
                action="启用远程日志留存，防止本地日志被清理",
                reason="攻击者尝试清理痕迹",
            ))

        if not acts:
            acts.append(DefenseAction(priority=3, action="继续观察，暂不处置", reason="证据不足"))

        acts.sort(key=lambda a: a.priority)
        return acts[:6]

    # ------------------------------------------------------------------
    def _draft(self, risk, attacker, iocs, ttps, actions, ver) -> str:
        lines = [
            f"风险等级：{RISK_LABEL[risk]}",
            f"攻击者：{attacker['type_label']}，技能 {attacker['skill']}，意图 {attacker['intent_label']}",
            f"IOC {len(iocs)} 条，ATT&CK {len(ttps)} 项",
            f"校验结论：{ver.get('verdict', 'unknown')}",
        ]
        for a in actions[:3]:
            lines.append(f"- P{a.priority} {a.action}")
        lines.append("请写成 2~3 句面向客户的处置摘要。")
        return "\n".join(lines)

    def _fake(self, risk, attacker, counts, ver) -> str:
        head = f"本次会话风险等级为{RISK_LABEL[risk]}"
        if risk == "review":
            head += "（校验未通过，需人工复核）"
        parts = [head]
        if counts.get("initial_access"):
            parts.append("攻击者已成功登录蜜罐")
        if counts.get("credential_access"):
            parts.append("并读取了凭据文件")
        if counts.get("collection"):
            parts.append("随后尝试批量导出数据")
        return "，".join(parts) + "。建议先封禁来源 IP、轮换相关凭据，再核查真实资产是否存在同源暴露。"
