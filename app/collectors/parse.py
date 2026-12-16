"""
Cowrie 日志解析与归一化（纯函数，不碰数据库，便于单测）。

输入：一行 cowrie.json（JSON 字符串）
输出：可写入 EventRecord 的 dict；无法识别时返回 None
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# eventid -> (event_type, 基础阶段, 基础严重度)
# ---------------------------------------------------------------------------
EVENT_MAP: dict[str, tuple[str, str, int]] = {
    "cowrie.session.connect": ("session_start", "recon", 10),
    "cowrie.session.params": ("session_params", "recon", 10),
    "cowrie.client.version": ("client_fingerprint", "recon", 15),
    "cowrie.client.kex": ("client_fingerprint", "recon", 15),
    "cowrie.client.fingerprint": ("client_fingerprint", "recon", 15),
    "cowrie.client.size": ("client_size", "recon", 5),
    "cowrie.login.failed": ("auth_failure", "brute_force", 40),
    "cowrie.login.success": ("auth_success", "initial_access", 85),
    "cowrie.command.input": ("command", "unknown", 50),
    "cowrie.command.failed": ("command_failed", "unknown", 30),
    "cowrie.session.closed": ("session_end", "session", 5),
    "cowrie.log.closed": ("session_end", "session", 5),
}

# ---------------------------------------------------------------------------
# 命令 -> 攻击阶段（顺序敏感：越靠前优先级越高）
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# 命令 -> 攻击阶段
# 匹配顺序很重要（先专用后通用）：
#   1. 横向移动用正则，要求 ssh/scp 出现在命令开头或分隔符后
#      —— 否则 "ls /root/.ssh" 会被误判为横向
#   2. 凭据访问含 ".ssh"，在横向之后、发现之前
# ---------------------------------------------------------------------------
_STAGE_RULES: list[tuple[str, list[str]]] = [
    ("evasion", [
        "history -c", "unset histfile", "rm -rf", "rm -f", "shred ",
        "truncate ", "> /var/log",
    ]),
    ("collection", [
        "mysqldump", "tar czf", "tar -czf", "zip -r",
        "find / -name", "find / -type", "locate ", "pg_dump",
    ]),
    ("lateral", [
        "mysql -h", "psql -h", "psexec", "net use", "ssh-copy-id",
    ]),
    ("credential_access", [
        ".env", "id_rsa", "id_dsa", ".ssh", "credentials", ".aws",
        "shadow", "config/database", "database.yml", "wp-config",
        "secrets", "token", ".git-credentials",
    ]),
    ("discovery", [
        "nmap", "arp -a", "ifconfig", "ip addr", "ip a", "netstat",
        "/etc/hosts", "whoami", "uname", "ps aux", "ps -ef",
        "ls ", "ls", "cat /etc/passwd", "cat /etc/os-release",
        "find ", "df -h", "env",
    ]),
    ("execution", [
        "wget ", "curl ", "chmod +x", "bash ", "/bin/sh", "python ",
        "perl ", "nc -", "ncat",
    ]),
]

# 横向移动：ssh/scp 必须出现在命令首或分隔符后
_LATERAL_RX = re.compile(r"(^|[\s;|&])(ssh|scp|sshpass|rdp)(\s|$)")

# 短命令：避免 "id" 命中 "idle"、"ls" 命中 "false"
_DISCOVERY_RX = re.compile(r"(^|[\s;|&])(id|ps|ls|df|env|whoami)([\s;|&]|$)")


def infer_stage(command: str) -> str:
    """按命令内容推断攻击阶段。空命令返回 unknown。"""
    if not command:
        return "unknown"
    low = command.lower()

    # 横向优先（但要防止 .ssh 路径误判）
    if _LATERAL_RX.search(low):
        return "lateral"

    for stage, patterns in _STAGE_RULES:
        for p in patterns:
            if p in low:
                return stage

    if _DISCOVERY_RX.search(low):
        return "discovery"
    return "unknown"

# 命令阶段 -> 严重度
_STAGE_SEVERITY = {
    "recon": 15,
    "session": 5,
    "evasion": 70,
    "collection": 88,
    "lateral": 85,
    "credential_access": 80,
    "discovery": 45,
    "execution": 60,
    "unknown": 50,
}


def severity_for(event_type: str, stage: str) -> int:
    """严重度：登录成功/数据收集最高，侦察最低。"""
    if event_type == "auth_success":
        return 85
    if event_type == "auth_failure":
        return 40
    if event_type in ("session_start", "session_end", "client_size"):
        return 5
    if event_type == "client_fingerprint":
        return 15
    base = _STAGE_SEVERITY.get(stage, 50)
    if event_type == "command_failed":
        # 命令没执行成功，降低权重
        return min(40, base)
    return base


def parse_ts(value: str) -> datetime:
    """Cowrie 的时间是 ISO8601 + Z；转成 naive UTC 存库。"""
    if not value:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        return datetime.now(timezone.utc).replace(tzinfo=None)


def make_dedup_key(session_key: str, timestamp: str, eventid: str, payload: str) -> str:
    """去重指纹：同一会话的同一条事件，无论导入多少次都只算一次。"""
    raw = f"{session_key}|{timestamp}|{eventid}|{payload}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _payload_of(rec: dict) -> str:
    """取事件里最能区分身份的内容，用于去重。"""
    return (
        rec.get("input")
        or rec.get("username")
        or rec.get("version")
        or rec.get("message")
        or ""
    )


def normalize(line: str, source: str = "cowrie") -> dict | None:
    """把一行原始日志变成统一的字段 dict；解析失败返回 None。"""
    line = line.strip()
    if not line or not line.startswith("{"):
        return None

    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return None

    eventid = rec.get("eventid", "")
    if not eventid:
        return None

    event_type, stage, _ = EVENT_MAP.get(eventid, ("unknown", "unknown", 50))

    command = rec.get("input", "") or ""
    if event_type in ("command", "command_failed"):
        # 失败的命令同样要判阶段：攻击者打了什么，比打没打成更重要
        stage = infer_stage(command)

    severity = severity_for(event_type, stage)
    session_key = rec.get("session", "") or ""
    timestamp = rec.get("timestamp", "")

    return {
        "source": source,
        "sensor": rec.get("sensor", "") or "",
        "session_key": session_key,
        "eventid": eventid,
        "event_type": event_type,
        "stage": stage,
        "severity": severity,
        "src_ip": rec.get("src_ip", "") or "",
        "username": rec.get("username", "") or "",
        "command": command,
        "raw": line,
        "dedup_key": make_dedup_key(session_key, timestamp, eventid, _payload_of(rec)),
        "ts": parse_ts(timestamp),
    }


# ---------------------------------------------------------------------------
# 会话级聚合（给观测 Agent 用，也用于接口返回摘要）
# ---------------------------------------------------------------------------
def summarize(events: list[dict]) -> dict:
    """对一组同会话事件做摘要：阶段序列、命令数、最高严重度。"""
    stages: list[str] = []
    for e in events:
        s = e["stage"]
        if s in ("unknown", "") or (stages and stages[-1] == s):
            continue
        stages.append(s)

    commands = [e for e in events if e["event_type"] == "command"]
    return {
        "event_count": len(events),
        "command_count": len(commands),
        "max_severity": max((e["severity"] for e in events), default=0),
        "stage_path": stages,
        "has_login_success": any(e["event_type"] == "auth_success" for e in events),
        "src_ips": sorted({e["src_ip"] for e in events if e["src_ip"]}),
    }



