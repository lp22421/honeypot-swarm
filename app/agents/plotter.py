"""
最终攻击链式意图绘图 Agent

职责：把上游信息搜集与攻击链分析的结论绘制成一张「攻击链 — 意图」图：
  · 来源节点 → 各攻击阶段节点 → 最终意图节点
  · 每个阶段标注对应意图、严重度和关键命令
  · 图节点/边用结构化数据返回，前端渲染成链路图

输入：信息搜集 Agent 的 Observation + 分析总结攻击链 Agent 的 Profile（含风险 / 意图 / 预测）
输出：AttackGraph（nodes / edges / narrative）
"""
from __future__ import annotations

from ..models import EventRecord
from .base import AgentContext, BaseAgent
from .contracts import AttackGraph, GraphEdge, GraphNode
from .observer import STAGE_LABEL

STAGE_INTENT = {
    "recon": "探测入口与暴露面",
    "brute_force": "尝试猜解登录凭据",
    "initial_access": "获取初始访问入口",
    "discovery": "摸清主机与网络环境",
    "credential_access": "窃取凭据与密钥",
    "lateral": "尝试横向移动",
    "collection": "收集并打包数据",
    "execution": "执行命令与载荷",
    "evasion": "清理痕迹与规避检测",
}

RISK_SEVERITY = {"high": 90, "medium": 60, "low": 30, "review": 70}


class IntentPlotAgent(BaseAgent):
    name = "designer"
    model = "strong"

    async def run(self, ctx: AgentContext, observation: dict | None = None,
                  profile: dict | None = None) -> dict:
        obs = observation or {}
        prof = profile or {}
        path = [s for s in (obs.get("stage_path") or []) if s]
        counts: dict[str, int] = obs.get("stage_counts") or {}
        findings: list[dict] = obs.get("findings") or []
        source_ip = self._source_ip(ctx.events, prof)

        nodes: list[GraphNode] = [
            GraphNode(id="source", kind="source", stage="source", label="来源 IP",
                      intent="攻击入口", severity=10, summary=source_ip)
        ]
        edges: list[GraphEdge] = []
        prev = "source"

        for idx, stage in enumerate(path, start=1):
            stage_events = [e for e in ctx.events if (e.stage or "") == stage]
            top = sorted(stage_events, key=lambda e: e.severity or 0, reverse=True)
            commands: list[str] = []
            for e in top:
                cmd = (e.command or "").strip()
                if cmd and cmd not in commands:
                    commands.append(cmd[:140])
                if len(commands) >= 2:
                    break
            finding = next((f for f in findings if f.get("stage") == stage), None)
            summary = str((finding or {}).get("title") or "")
            if not summary:
                summary = f"{counts.get(stage, len(stage_events))} 条事件"
            severity = max([int(e.severity or 0) for e in stage_events] or [0])
            node = GraphNode(
                id=f"n{idx}", kind="stage", stage=stage,
                label=STAGE_LABEL.get(stage, stage),
                intent=STAGE_INTENT.get(stage, "推进攻击"),
                severity=severity, summary=summary[:200], commands=commands,
            )
            nodes.append(node)
            edges.append(GraphEdge(source=prev, target=node.id))
            prev = node.id

        intent = str(prof.get("intent") or "unknown")
        intent_label = str(prof.get("intent_label") or "未判定")
        risk_level = str(prof.get("risk_level") or "low")
        risk_label = str(prof.get("risk_label") or "低")
        predicted = [p for p in (prof.get("predicted_next") or []) if p]
        intent_summary = f"风险 {risk_label}"
        if predicted:
            intent_summary += f" · 下一步：{predicted[0]}"

        nodes.append(GraphNode(
            id="intent", kind="intent", stage="intent",
            label=f"最终意图：{intent_label}",
            intent=predicted[0] if predicted else "攻击链完成",
            severity=RISK_SEVERITY.get(risk_level, 30),
            summary=intent_summary[:200],
        ))
        edges.append(GraphEdge(source=prev, target="intent"))

        labels = [STAGE_LABEL.get(s, s) for s in path]
        if labels:
            narrative = (
                f"已绘制攻击链意图图：{source_ip} → {' → '.join(labels)} "
                f"→ 最终意图「{intent_label}」。风险等级：{risk_label}。"
            )
        else:
            narrative = (
                f"未识别到明确的攻击链阶段；当前最终意图「{intent_label}」，"
                f"风险等级：{risk_label}。"
            )

        graph = AttackGraph(
            session_id=ctx.session_id,
            title="攻击链意图图",
            source_ip=source_ip,
            intent=intent,
            intent_label=intent_label,
            risk_level=risk_level,
            risk_label=risk_label,
            nodes=nodes,
            edges=edges,
            narrative=narrative,
            confidence=float(prof.get("confidence") or 0.0),
            provider="rules",
            tokens=0,
        )
        data = graph.model_dump(mode="json")

        # 如果管理员配置了 Skill 或 MCP 工具，让模型按强制规范 / 工具结果重写图注；
        # 图结构本身由规则生成，额外上下文影响图注文字与合规要求。
        from ..llm.client import llm_has_guidance
        if llm_has_guidance(ctx.llm):
            stage_text = " → ".join(labels) if labels else "未识别到明确阶段"
            prompt = (
                f"攻击链意图图：\n来源 IP：{source_ip}\n阶段链：{stage_text}\n"
                f"最终意图：{intent_label}\n风险等级：{risk_label}\n"
                f"已有图注：{narrative}\n\n"
                "请严格遵守系统 Skill 规范，为这张攻击链意图图撰写 1~3 句图注；"
                "不要编造图中没有的证据。"
            )
            try:
                res = await ctx.llm.chat(
                    messages=[
                        {"role": "system",
                         "content": "你是攻击链可视化分析师，只负责为已生成的攻击链意图图撰写图注；"
                                    "必须严格执行系统 Skill 规范。"},
                        {"role": "user", "content": prompt},
                    ],
                    temperature=0.2, max_tokens=300, fake_draft=narrative,
                )
                if res.text and res.text.strip():
                    data["narrative"] = res.text.strip()
                    data["provider"] = res.provider
                    data["tokens"] = int(res.total_tokens or 0)
            except Exception:  # noqa: BLE001
                pass

        from .flowchart import render_attack_graph_svg
        data["svg"] = render_attack_graph_svg(data)
        return data

    @staticmethod
    def _source_ip(events: list[EventRecord], prof: dict) -> str:
        signals = prof.get("signals") or {}
        ip = signals.get("primary_src_ip") if isinstance(signals, dict) else ""
        if ip and str(ip) != "unknown":
            return str(ip)
        for e in events:
            if e.src_ip:
                return e.src_ip
        return "unknown"
