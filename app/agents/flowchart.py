"""
攻击链意图图 · 真正的 SVG 流程图渲染

最终攻击链式意图绘图 Agent 产出 nodes / edges 后，由这里生成一张自包含的
SVG 流程图（可直接内嵌展示 / 下载为 SVG 或 PNG）：
  来源（开始）→ 各攻击阶段（处理流程）→ 最终意图（结束）
"""
from __future__ import annotations

import html
import uuid

FONT = "'Microsoft YaHei', 'PingFang SC', 'Noto Sans CJK SC', 'Segoe UI', sans-serif"
MONO = "'Cascadia Mono', Consolas, 'Courier New', monospace"

NODE_W = 200
NODE_H = 138
GAP = 56
MARGIN = 28
NODE_TOP = 78


def _units(text: str) -> int:
    return sum(2 if ord(ch) > 127 else 1 for ch in text)


def _clip(text, max_units: int) -> str:
    t = str(text or "").strip()
    chars: list[str] = []
    used = 0
    for ch in t:
        w = 2 if ord(ch) > 127 else 1
        if used + w > max_units:
            break
        chars.append(ch)
        used += w
    s = "".join(chars)
    return s + ("…" if len(chars) < len(t) else "")


def _wrap(text, max_units: int, max_lines: int = 2) -> list[str]:
    t = str(text or "").strip().replace("\n", " ")
    t = " ".join(t.split())
    if not t:
        return []
    lines: list[str] = []
    cur = ""
    used = 0
    i = 0
    while i < len(t) and len(lines) < max_lines:
        ch = t[i]
        w = 2 if ord(ch) > 127 else 1
        if used + w > max_units and cur:
            lines.append(cur)
            cur = ""
            used = 0
            continue
        cur += ch
        used += w
        i += 1
    if cur:
        if i < len(t) and len(lines) == max_lines - 1:
            cur = cur[:-1] + "…"
        lines.append(cur)
    elif i < len(t) and lines and len(lines) == max_lines:
        lines[-1] = lines[-1][:-1] + "…"
    return lines


def _node_style(node: dict) -> tuple[str, str, str, str]:
    kind = node.get("kind") or "stage"
    if kind == "source":
        return "#64748b", "#0d1a2a", "#94a3b8", "攻击来源"
    if kind == "intent":
        return "#8b5cf6", "#171335", "#c4b5fd", "最终意图"
    severity = int(node.get("severity") or 0)
    if severity >= 80:
        return "#ef4444", "#1b1117", "#fca5a5", "阶段"
    if severity >= 45:
        return "#f59e0b", "#1c1710", "#fcd34d", "阶段"
    return "#22d3ee", "#0b1a22", "#67e8f9", "阶段"


def render_attack_graph_svg(graph: dict) -> str:
    """把 AttackGraph 的 nodes / edges 渲染成 SVG 流程图字符串。"""
    graph = graph or {}
    nodes = [n for n in (graph.get("nodes") or []) if isinstance(n, dict)]
    if not nodes:
        return ""

    title = _clip(graph.get("title") or "攻击链意图图", 30)
    intent_label = graph.get("intent_label") or "未判定"
    risk_label = graph.get("risk_label") or "—"
    source_ip = graph.get("source_ip") or "—"
    confidence = graph.get("confidence")
    conf_text = f" · 置信度 {confidence}" if confidence not in (None, "") else ""

    n = len(nodes)
    width = int(MARGIN * 2 + n * NODE_W + (n - 1) * GAP)
    marker_id = f"arrow-{uuid.uuid4().hex[:8]}"

    narrative = graph.get("narrative") or ""
    nar_max_units = min(220, max(40, int((width - MARGIN * 2) / 6.2)))
    nar_lines = _wrap(narrative, nar_max_units, max_lines=2)
    node_bottom = NODE_TOP + NODE_H
    nar_top = node_bottom + 30
    height = int(nar_top + max(1, len(nar_lines)) * 18 + 10) if nar_lines else int(node_bottom + 24)

    out: list[str] = []
    out.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{html.escape(title)}" '
        f'font-family="{html.escape(FONT)}">'
    )
    out.append(
        f'<defs><marker id="{marker_id}" markerWidth="10" markerHeight="10" refX="9" refY="5" '
        'orient="auto" markerUnits="strokeWidth"><path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b"/></marker></defs>'
    )
    out.append(
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="14" fill="#0a1522" '
        'stroke="#1e2f45" stroke-width="1"/>'
    )

    # 标题区
    out.append(
        f'<text x="{MARGIN}" y="34" font-size="20" font-weight="700" fill="#e6f1ff">{html.escape(title)}</text>'
    )
    out.append(
        f'<text x="{width - MARGIN}" y="33" text-anchor="end" font-size="10" fill="#64748b">'
        '最终攻击链式意图绘图 Agent 生成</text>'
    )
    subtitle = (
        f"意图：{intent_label} · 风险：{risk_label} · 来源 IP：{source_ip}{conf_text}"
    )
    out.append(
        f'<text x="{MARGIN}" y="57" font-size="11.5" fill="#94a3b8">{html.escape(subtitle)}</text>'
    )

    # 连线
    for i in range(n - 1):
        x1 = MARGIN + i * (NODE_W + GAP) + NODE_W + 6
        x2 = MARGIN + (i + 1) * (NODE_W + GAP) - 8
        y = NODE_TOP + NODE_H / 2
        out.append(
            f'<line x1="{x1}" y1="{y}" x2="{x2}" y2="{y}" stroke="#64748b" stroke-width="1.6" '
            f'marker-end="url(#{marker_id})"/>'
        )

    # 节点
    for i, node in enumerate(nodes):
        x = MARGIN + i * (NODE_W + GAP)
        y = NODE_TOP
        border, bg, accent, kicker = _node_style(node)
        rx = 24 if (node.get("kind") in ("source", "intent")) else 12
        label = _clip(node.get("label") or "未命名", 24)
        intent_lines = _wrap(node.get("intent") or "", 29, max_lines=2)
        summary = _clip(node.get("summary") or "", 34)
        commands = node.get("commands") or []
        command = _clip(commands[0] if commands else "", 38)

        tip = " · ".join(x for x in [
            node.get("label"), node.get("intent"), node.get("summary"),
            (commands[0] if commands else ""),
        ] if x)
        out.append(f"<g><title>{html.escape(tip)}</title>")
        out.append(
            f'<rect x="{x}" y="{y}" width="{NODE_W}" height="{NODE_H}" rx="{rx}" '
            f'fill="{bg}" stroke="{border}" stroke-width="1.4"/>'
        )
        out.append(
            f'<text x="{x + 14}" y="{y + 21}" font-size="9.5" letter-spacing="0.6" fill="#7f96ad">'
            f'{html.escape(kicker)}</text>'
        )
        out.append(
            f'<text x="{x + 14}" y="{y + 44}" font-size="14" font-weight="700" fill="#e6f1ff">'
            f'{html.escape(label)}</text>'
        )
        for j, line in enumerate(intent_lines[:2]):
            out.append(
                f'<text x="{x + 14}" y="{y + 64 + j * 15}" font-size="11" fill="#67e8f9">'
                f'{html.escape(line)}</text>'
            )
        if summary:
            out.append(
                f'<text x="{x + 14}" y="{y + 99}" font-size="10" fill="#94a3b8">'
                f'{html.escape(summary)}</text>'
            )
        if command:
            out.append(
                f'<text x="{x + 14}" y="{y + 119}" font-size="9.5" fill="#cbd5e1" '
                f'font-family="{html.escape(MONO)}" xml:space="preserve">'
                f'{html.escape(command)}</text>'
            )
        out.append("</g>")

    # 叙事
    for j, line in enumerate(nar_lines):
        out.append(
            f'<text x="{MARGIN}" y="{nar_top + j * 18}" font-size="11" fill="#94a3b8">'
            f'{html.escape(line)}</text>'
        )
    out.append("</svg>")
    return "".join(out)


def ensure_graph_svg(result: dict | None) -> dict | None:
    """读取历史结果时，如果只有 nodes/edges（旧版）就补生成 SVG。"""
    if not isinstance(result, dict):
        return result
    if result.get("nodes") and not result.get("svg"):
        result["svg"] = render_attack_graph_svg(result)
    return result
