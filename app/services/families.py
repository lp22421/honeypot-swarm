"""
攻击家族识别与专用处置建议（目前：fastjson 反序列化）。

用于把「阶段链」进一步落到具体的攻击类型与下一步操作。
"""
from __future__ import annotations

FASTJSON_MARKERS = (
    "@type", "autotype", "jdbcrowsetimpl", "templatesimpl",
    "inet4address", "dnslog", "fastjson",
)


def describe(events) -> tuple[str, str] | None:
    """识别事件集合里的攻击家族 → (code, label)。"""
    text = " ".join(
        f"{getattr(e, 'eventid', '')} {getattr(e, 'command', '')} {getattr(e, 'raw', '')}"
        for e in events
    ).lower()
    if any(m in text for m in FASTJSON_MARKERS):
        return "fastjson", "Fastjson 反序列化攻击"
    return None


# 事件类型 → (步骤名, 阶段)
_STEP_OF = {
    "http.request": ("接口探测", "recon"),
    "http.error": ("畸形 JSON 探错", "recon"),
    "http.fastjson.autotype": ("autoType 探测", "initial_access"),
    "http.fastjson.jndi": ("JNDI 注入（LDAP/RMI）", "execution"),
    "http.fastjson.templates": ("TemplatesImpl 字节码", "execution"),
    "http.fastjson.dnslog": ("DNSLog 外带", "execution"),
    "http.webshell": ("WebShell 访问", "execution"),
    "http.exec": ("命令执行", "execution"),
    "http.cred.read": ("凭据文件读取", "credential_access"),
}
_STEP_ORDER = [
    "接口探测", "畸形 JSON 探错", "autoType 探测", "JNDI 注入（LDAP/RMI）",
    "TemplatesImpl 字节码", "DNSLog 外带", "WebShell 访问", "命令执行", "凭据文件读取",
]


def fastjson_steps(events) -> list[dict]:
    """按时间顺序把事件归纳成 fastjson 攻击链的步骤。"""
    bucket: dict[str, dict] = {}
    for e in events:
        hit = _STEP_OF.get(getattr(e, "eventid", ""))
        if not hit:
            continue
        title, stage = hit
        b = bucket.setdefault(title, {
            "title": title, "stage": stage, "count": 0,
            "severity": 0, "sample": "",
        })
        b["count"] += 1
        b["severity"] = max(b["severity"], int(getattr(e, "severity", 0) or 0))
        if not b["sample"]:
            b["sample"] = (getattr(e, "command", "") or "")[:160]

    return [bucket[t] for t in _STEP_ORDER if t in bucket]


def fastjson_actions(ip: str) -> list[dict]:
    """针对 fastjson 攻击的下一步建议。"""
    return [
        {"priority": 1,
         "action": f"立即封禁来源 IP {ip}",
         "reason": "已出现 fastjson 反序列化利用链（autoType / JNDI 等）"},
        {"priority": 1,
         "action": "升级 fastjson 至 1.2.83 以上，或开启 SafeMode",
         "reason": "autoType 默认关闭后，JdbcRowSetImpl/TemplatesImpl 链失效"},
        {"priority": 1,
         "action": "排查出站 LDAP / RMI / DNS 解析记录",
         "reason": "JNDI 与 DNSLog 探测提示攻击者可能已尝试反连"},
        {"priority": 1,
         "action": "排查 WebShell 与异常 Java 子进程",
         "reason": "演示中出现 /shell.jsp 访问与命令执行接口调用"},
        {"priority": 2,
         "action": "在 WAF 临时拦截 @type / autoType / JdbcRowSetImpl / TemplatesImpl 特征",
         "reason": "升级前作为临时缓解"},
        {"priority": 2,
         "action": "审计 /api/user、/api/exec 的业务影响并轮换相关凭据",
         "reason": "攻击者已触达业务接口与命令执行入口"},
    ]
