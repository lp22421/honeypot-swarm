"""
Agent 自主使用 MCP 工具：发现工具 → 结合主会话命令判断是否调用 → 执行 → 把结果交给 Agent。

每个 Agent 独立执行一次判断；只有当前 Agent 绑定的、已启用的 MCP 服务器会被发现。
假模型（fake）下由规则根据关键词模拟判断；接入真实模型后由模型自行决定。
"""
from __future__ import annotations

import asyncio
import json
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AgentMcpLink, McpServer
from .mcp_client import McpConnection

MAX_TOOL_CALLS = 3
MAX_RESULT_CHARS = 2500
MAX_CONTEXT_CHARS = 9000
MAX_SCHEMA_CHARS = 2200

_STOP_WORDS = {
    "the", "and", "for", "with", "from", "this", "that", "please", "agent", "tool", "tools",
    "mcp", "use", "using", "call", "analysis", "analyze", "data", "info",
    "查看", "这个", "那个", "事件", "需要", "可以", "使用", "调用", "工具", "查询", "分析",
    "一下", "结果", "数据", "信息", "相关", "是否", "进行", "请", "的", "了", "和", "与",
    "你", "我", "他", "在", "对", "为", "把", "被", "中", "上", "下", "一个", "进行",
}

# 假模型兜底判断时，对安全领域中文关键词做英文同义扩展，便于匹配英文工具描述。
_ZH_ALIASES = {
    "攻击技术": ["technique", "techniques", "attack", "ttp"],
    "攻击手段": ["technique", "techniques", "attack", "method"],
    "攻击链": ["attack", "chain", "technique"],
    "技术": ["technique", "techniques"],
    "缓解措施": ["mitigation", "mitigations", "countermeasure", "countermeasures", "d3fend"],
    "缓解": ["mitigation", "mitigations", "countermeasure", "countermeasures", "d3fend"],
    "防御": ["defense", "mitigation", "countermeasure", "countermeasures", "d3fend"],
    "攻击组织": ["actor", "actors", "group", "groups"],
    "攻击者": ["actor", "actors", "group", "groups"],
    "团伙": ["actor", "actors", "group", "groups"],
    "搜索": ["search"],
    "查找": ["search", "lookup"],
    "查询": ["search", "lookup"],
    "详情": ["context"],
    "上下文": ["context"],
    "数据集": ["dataset", "datasets"],
    "映射": ["crosswalk", "mapping"],
    "交叉": ["crosswalk"],
    "覆盖": ["coverage"],
}


def mcp_servers_for_agent(db: Session, agent_key: str) -> list[McpServer]:
    rows = db.scalars(
        select(McpServer)
        .join(AgentMcpLink, AgentMcpLink.mcp_id == McpServer.id)
        .where(AgentMcpLink.agent_key == agent_key, McpServer.enabled == 1)
        .order_by(McpServer.id.asc())
    ).all()
    return list(rows)


def _discover(server: McpServer) -> list[dict]:
    with McpConnection(server) as conn:
        raw_tools = conn.list_tools()
    tools: list[dict] = []
    for tool in raw_tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "").strip()
        if not name:
            continue
        schema = tool.get("inputSchema") or tool.get("input_schema") or {}
        if not isinstance(schema, dict):
            schema = {}
        tools.append({
            "server_id": server.id,
            "server": server.name,
            "name": name,
            "description": str(tool.get("description") or "")[:800],
            "input_schema": schema,
        })
    return tools


def build_event_context(events, command: str, limit: int = 10) -> str:
    events = list(events or [])
    counts: dict[str, int] = {}
    ips: list[str] = []
    users: list[str] = []
    commands: list[str] = []
    for event in events:
        stage = getattr(event, "stage", None) or "unknown"
        counts[stage] = counts.get(stage, 0) + 1
        ip = getattr(event, "src_ip", "") or ""
        if ip and ip not in ips:
            ips.append(ip)
        user = getattr(event, "username", "") or ""
        if user and user not in users:
            users.append(user)
        cmd = (getattr(event, "command", "") or "").strip()
        if cmd and cmd not in commands:
            commands.append(cmd[:180])
    lines = [
        f"主会话命令：{command or '（无附加命令，执行常规分析）'}",
        f"事件总数：{len(events)}",
        "阶段分布：" + ("、".join(f"{k}×{v}" for k, v in sorted(counts.items(), key=lambda x: -x[1])) or "无"),
        "来源 IP：" + ("、".join(ips[:6]) or "无"),
        "账号：" + ("、".join(users[:6]) or "无"),
        "关键命令：" + ("；".join(commands[:limit]) or "无"),
    ]
    return "\n".join(lines)[:4000]


# ---------------------------------------------------------------------------
# 关键词判断（用于假模型 / 决策解析失败时的兜底）
# ---------------------------------------------------------------------------
def _tokens(text: str) -> set[str]:
    t = str(text or "").lower()
    out = set(re.findall(r"[a-z0-9][a-z0-9_.-]{1,}", t))
    for seg in re.findall(r"[\u4e00-\u9fff]+", t):
        if len(seg) == 1:
            out.add(seg)
        for i in range(len(seg) - 1):
            out.add(seg[i:i + 2])
    return {x for x in out if x and x not in _STOP_WORDS}


def _extract_values(text: str) -> dict:
    t = str(text or "")
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", t)
    urls = re.findall(r"https?://[^\s'\"<>]+", t)
    hashes = re.findall(r"\b[a-fA-F0-9]{32,64}\b", t)
    cves = re.findall(r"\bCVE-\d{4}-\d{3,}\b", t, flags=re.I)
    techniques = re.findall(r"\bT\d{4}(?:\.\d{3})?\b", t, flags=re.I)
    groups = re.findall(r"\bG\d{4}\b", t, flags=re.I)
    files = re.findall(r"(?:/[\w./-]+|~?/[\w./-]+|[A-Za-z]:\\[\w\\.-]+)", t)
    users = re.findall(r"(?:username|account|user|账号|用户名)\s*[:=：]\s*([\w.-]+)", t, flags=re.I)
    domains = re.findall(
        r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", t, flags=re.I)
    domains = [d for d in domains if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", d)]
    return {"ips": ips, "urls": urls, "hashes": hashes, "cves": cves,
            "techniques": list(dict.fromkeys(x.upper() for x in techniques)),
            "groups": list(dict.fromkeys(x.upper() for x in groups)),
            "files": files, "users": users, "domains": domains}


def _value_for(prop: str, spec: dict, command: str, context: str) -> object | None:
    name = prop.lower()
    vals = _extract_values(f"{command}\n{context}")
    want_array = spec.get("type") == "array" or isinstance(spec.get("items"), dict)

    def pick(candidates) -> object | None:
        if not candidates:
            return None
        if want_array:
            return list(dict.fromkeys(candidates))[:10]
        return candidates[0]

    if "ip" in name or name in ("address", "indicator", "observable"):
        val = pick(vals["ips"])
    elif "url" in name or "uri" in name:
        val = pick(vals["urls"])
    elif any(k in name for k in ("domain", "hostname", "fqdn")):
        val = pick(vals["domains"] or vals["ips"])
    elif any(k in name for k in ("hash", "md5", "sha")):
        val = pick(vals["hashes"])
    elif "cve" in name:
        val = pick(vals["cves"])
    elif any(k in name for k in ("user", "account", "login")) or "账号" in name:
        val = pick(vals["users"])
    elif any(k in name for k in ("file", "path")) or "路径" in name:
        val = pick(vals["files"])
    elif name in ("technique", "technique_id", "techniques", "attack_id", "attack_ids"):
        val = pick(vals["techniques"])
    elif name in ("ref", "refs", "reference", "object", "object_id", "id", "identifier"):
        val = pick(vals["techniques"] or vals["groups"] or vals["cves"])
    elif any(k in name for k in ("actor", "actors", "group", "groups", "campaign")):
        val = pick(vals["groups"])
    elif any(k in name for k in ("query", "keyword", "search", "text", "prompt", "input",
                                 "command", "cmd", "q")):
        # 安全工具常用查询参数：优先提取 ATT&CK 技术编号，避免把整个中文指令当查询词
        val = " ".join(vals["techniques"][:3]) if vals["techniques"] else (command or context[:500])
        if val and want_array:
            val = [val]
    elif any(k in name for k in ("ioc", "indicator", "observable")):
        val = pick(vals["ips"] or vals["domains"] or vals["urls"] or vals["hashes"])
    else:
        return None
    if val is None or val == "" or val == []:
        return None
    return val


def fill_arguments(schema: dict, command: str, context: str) -> dict | None:
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return {}
    required = schema.get("required") if isinstance(schema.get("required"), list) else []
    args: dict = {}
    for prop, spec in props.items():
        if not isinstance(spec, dict):
            continue
        value = _value_for(prop, spec, command, context)
        if value is not None:
            args[prop] = value
        elif prop in required:
            return None
    return args


def heuristic_decision(command: str, role_text: str, context: str, tools: list[dict]) -> dict:
    cmd = str(command or "").strip()
    alias_tokens: set[str] = set()
    for zh, aliases in _ZH_ALIASES.items():
        if zh in cmd:
            alias_tokens.update(aliases)
    query_cmd = _tokens(cmd + " " + role_text) | alias_tokens
    query_ctx = _tokens(context)
    explicit = any(k in cmd.lower() for k in ("mcp", "工具", "tool", "调用"))
    scored: list[tuple[int, dict, set[str]]] = []
    for tool in tools:
        props = tool.get("input_schema", {}).get("properties", {})
        prop_names = " ".join(props.keys()) if isinstance(props, dict) else ""
        tool_tokens = _tokens(f"{tool['name']} {tool['description']} {prop_names}")
        score = 2 * len(tool_tokens & query_cmd) + len(tool_tokens & query_ctx)
        if score > 0 or explicit:
            scored.append((score, tool, tool_tokens & (query_cmd | query_ctx)))
    scored.sort(key=lambda x: x[0], reverse=True)
    threshold = 1 if explicit else 2
    calls: list[dict] = []
    for score, tool, overlap in scored:
        if len(calls) >= MAX_TOOL_CALLS:
            break
        if score < threshold:
            continue
        args = fill_arguments(tool.get("input_schema") or {}, cmd, context)
        if args is None:
            continue
        reason = (
            "命令与工具描述关键词匹配：" + "、".join(sorted(overlap)[:6])
            if overlap else "主会话明确要求调用工具，选择最相关工具"
        )
        calls.append({
            "server_id": tool["server_id"],
            "server": tool["server"],
            "tool": tool["name"],
            "arguments": args,
            "reason": reason,
        })
    return {"calls": calls}


# ---------------------------------------------------------------------------
# 模型决策 + 调用
# ---------------------------------------------------------------------------
def _tool_brief(tool: dict) -> str:
    schema = json.dumps(tool.get("input_schema") or {}, ensure_ascii=False)
    if len(schema) > MAX_SCHEMA_CHARS:
        schema = schema[:MAX_SCHEMA_CHARS] + "…"
    return (
        f"- 服务器：{tool['server']}（id={tool['server_id']}）\n"
        f"  工具：{tool['name']}\n"
        f"  描述：{tool['description'] or '（无描述）'}\n"
        f"  参数 Schema：{schema}"
    )


def decision_messages(agent_name: str, role_text: str, command: str,
                      context: str, tools: list[dict]) -> list[dict]:
    system = (
        f"你是「{agent_name}」Agent，正在执行主会话下发的任务。"
        "在开始分析前，你必须自己判断：完成本次任务是否需要调用已绑定的 MCP 工具。"
        "只选择与任务直接相关的工具，不要为了调用而调用；不需要时返回空数组。"
        "只输出严格 JSON，不要输出 Markdown 或解释文字。格式："
        '{"calls":[{"server_id":1,"server":"服务器名称","tool":"工具名",'
        '"arguments":{...},"reason":"为什么需要调用"}]}。'
        "最多选择 3 个工具；arguments 必须符合对应参数 Schema；"
        "可以使用上下文中的 IP / 账号 / 命令等已知值；信息不足时不要猜测。"
    )
    user = (
        f"你的角色：{role_text or '安全分析 Agent'}\n\n"
        f"主会话命令：{command or '（无附加命令，执行常规分析）'}\n\n"
        f"上下文：\n{context}\n\n"
        f"可用 MCP 工具：\n" + ("\n".join(_tool_brief(t) for t in tools) or "（无）")
    )
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def _parse_json(text: str) -> dict | None:
    raw = str(text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z]*\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    start, end = raw.find("{"), raw.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(raw[start:end + 1])
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def normalize_calls(decision: dict | None, tools: list[dict]) -> list[dict]:
    if not isinstance(decision, dict):
        return []
    raw_calls = decision.get("calls")
    if raw_calls is None and isinstance(decision.get("tool"), str):
        raw_calls = [decision]
    if not isinstance(raw_calls, list):
        return []
    by_key = {(t["server_id"], t["name"]): t for t in tools}
    by_name = {t["name"]: t for t in tools}
    out: list[dict] = []
    seen: set[str] = set()
    for raw in raw_calls:
        if not isinstance(raw, dict):
            continue
        tool_name = str(raw.get("tool") or raw.get("name") or "").strip()
        if not tool_name:
            continue
        server_id = raw.get("server_id")
        try:
            server_id = int(server_id) if server_id is not None else None
        except (TypeError, ValueError):
            server_id = None
        tool = by_key.get((server_id, tool_name))
        if tool is None:
            # server 名称兜底
            server_name = str(raw.get("server") or "").strip()
            for candidate in tools:
                if candidate["name"] == tool_name and (
                        not server_name or candidate["server"] == server_name):
                    tool = candidate
                    break
        if tool is None:
            tool = by_name.get(tool_name)
        if tool is None:
            continue
        args = raw.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = None
        if not isinstance(args, dict):
            args = {}
        key = json.dumps([tool["server_id"], tool["name"], args], ensure_ascii=False, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "server_id": tool["server_id"],
            "server": tool["server"],
            "tool": tool["name"],
            "arguments": args,
            "reason": str(raw.get("reason") or "")[:300],
        })
        if len(out) >= MAX_TOOL_CALLS:
            break
    return out


def _result_text(result) -> str:
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            parts: list[str] = []
            for item in content:
                if isinstance(item, dict):
                    if item.get("type") == "text" or "text" in item:
                        parts.append(str(item.get("text") or ""))
                    else:
                        parts.append(json.dumps(item, ensure_ascii=False))
                else:
                    parts.append(str(item))
            if parts:
                return "\n".join(parts)
        return json.dumps(result, ensure_ascii=False)
    return str(result)


def _truncate(text: str, limit: int) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + "…"


def _execute_call(server: McpServer, call: dict) -> dict:
    trace = {
        "server_id": server.id,
        "server": server.name,
        "tool": call["tool"],
        "arguments": call.get("arguments") or {},
        "reason": call.get("reason") or "",
        "status": "done",
        "result": "",
        "error": "",
    }
    try:
        with McpConnection(server) as conn:
            result = conn.call_tool(call["tool"], call.get("arguments") or {})
        text = _result_text(result)
        trace["result"] = _truncate(text, MAX_RESULT_CHARS)
        if isinstance(result, dict) and result.get("isError"):
            trace["status"] = "error"
            trace["error"] = trace["result"]
    except Exception as exc:  # noqa: BLE001
        trace["status"] = "error"
        trace["error"] = _truncate(f"{type(exc).__name__}: {exc}", 600)
    return trace


def _tool_context(traces: list[dict]) -> str:
    if not traces:
        return ""
    lines = [
        "【MCP 工具调用结果】以下是你根据主会话命令自主判断后调用的 MCP 工具结果，"
        "请在分析中参考；如果工具结果与本地事件证据不一致，以事件证据为准。",
    ]
    for idx, trace in enumerate(traces, 1):
        status = "成功" if trace.get("status") == "done" else "失败"
        lines.append(
            f"{idx}. 服务器「{trace.get('server')}」工具 `{trace.get('tool')}`（{status}）\n"
            f"参数：{json.dumps(trace.get('arguments') or {}, ensure_ascii=False)}\n"
            f"结果：{trace.get('result') or trace.get('error') or '（无返回）'}"
        )
    return _truncate("\n\n".join(lines), MAX_CONTEXT_CHARS)


async def plan_and_call_mcp(db: Session, llm, agent_key: str, role_text: str,
                            command: str, context_text: str) -> dict:
    """让 Agent 自主决定并调用 MCP 工具，返回调用记录与供注入的结果上下文。"""
    try:
        servers = mcp_servers_for_agent(db, agent_key)
    except Exception as exc:  # noqa: BLE001
        return {"servers": [], "tools": [], "calls": [], "errors": [
            {"server": "", "error": _truncate(str(exc), 300)}], "context": ""}
    if not servers:
        return {}

    tools: list[dict] = []
    errors: list[dict] = []
    for server in servers:
        try:
            tools.extend(await asyncio.to_thread(_discover, server))
        except Exception as exc:  # noqa: BLE001
            errors.append({"server": server.name, "error": _truncate(f"{type(exc).__name__}: {exc}", 300)})

    info = {
        "servers": [s.name for s in servers],
        "tools": [f"{t['server']}/{t['name']}" for t in tools][:40],
        "calls": [],
        "errors": errors,
        "context": "",
    }
    if not tools:
        return info

    heuristic = heuristic_decision(command, role_text, context_text, tools)
    decision = None
    try:
        res = await llm.chat(
            messages=decision_messages(agent_key, role_text, command, context_text, tools),
            temperature=0.1,
            max_tokens=600,
            fake_draft=json.dumps(heuristic, ensure_ascii=False),
        )
        decision = _parse_json(res.text)
    except Exception as exc:  # noqa: BLE001
        decision = None
        errors.append({"server": "", "error": _truncate(f"工具判断调用失败：{type(exc).__name__}: {exc}", 300)})
    if decision is None:
        decision = heuristic

    calls = normalize_calls(decision, tools)
    server_by_id = {s.id: s for s in servers}
    traces: list[dict] = []
    for call in calls:
        server = server_by_id.get(call.get("server_id"))
        if server is None:
            continue
        trace = await asyncio.to_thread(_execute_call, server, call)
        traces.append(trace)

    info["calls"] = traces
    info["context"] = _tool_context(traces)
    return info
