"""
攻击手段识别：从事件 / 阶段分布中归纳出「这是什么攻击」并给出通俗原理。

规则负责识别（可解释、可复现），作为「分析总结攻击链 Agent」的固定输出：
  · attack_method            最主要攻击手段（一句话）
  · attack_method_principle  这个手段的简单原理
  · attack_techniques        本次识别到的全部手段（含各自原理与证据事件 id）
"""
from __future__ import annotations

from . import families

PRINCIPLE_FASTJSON = (
    "Fastjson 在反序列化 JSON 时会根据 @type 字段自动实例化类。攻击者利用 "
    "autoType 机制，通过 JdbcRowSetImpl、TemplatesImpl 等利用链触发 JNDI "
    "连接（LDAP/RMI/DNS）或加载远程字节码，从而在服务器 JVM 内执行任意命令。"
)
PRINCIPLE_WEBSHELL = (
    "攻击者先向服务器写入 WebShell 脚本（如 .jsp/.php），之后用 HTTP 请求调用该脚本，"
    "把系统命令作为参数执行，从而长期控制服务器。"
)
PRINCIPLE_HTTP_EXEC = (
    "Web 接口把用户可控的参数直接交给系统命令执行（缺少校验/白名单），"
    "攻击者调用该接口即可在服务器上运行任意命令。"
)
PRINCIPLE_SSH_BRUTE = (
    "攻击者用自动化脚本对 SSH 服务批量尝试常见用户名/密码组合，"
    "利用弱口令或默认凭据获得登录权限。"
)
PRINCIPLE_SSH_LOGIN = (
    "攻击者使用已知/泄露的账号口令或爆破成功的凭据正常登录 SSH 服务，"
    "认证通过后获得服务器 shell 权限。"
)
PRINCIPLE_CREDENTIAL = (
    "登录后读取应用配置、SSH 私钥、系统 shadow 或云凭据等文件"
    "（如 .env、id_rsa、credentials、database.yml），获取后续横向或窃取所需的凭据。"
)
PRINCIPLE_COLLECTION = (
    "攻击者定位数据库、备份或业务数据文件，并用 mysqldump、tar、zip 等命令打包导出，"
    "为把敏感数据外传做准备。"
)
PRINCIPLE_LATERAL = (
    "攻击者利用已获取的凭据或主机间的信任关系，通过 SSH 等方式登录内网其他主机，"
    "扩大控制范围。"
)
PRINCIPLE_DISCOVERY = (
    "使用 uname、id、ip addr、netstat、find 等命令收集系统、网络、账号与文件信息，"
    "为后续提权、横向移动或数据窃取做准备。"
)
PRINCIPLE_EVASION = (
    "执行 history -c、删除日志或临时文件，掩盖登录与操作痕迹，降低被发现概率。"
)
PRINCIPLE_RECON = (
    "攻击者连接 SSH 服务并暴露客户端指纹/版本信息，尚未成功认证或执行命令，"
    "通常是在探测服务与寻找入口。"
)

# 优先级用于挑选最主要手段：具体利用 > 爆破/登录 > 凭据/数据 > 探测/清理
_PRIORITY = {
    "fastjson": 100,
    "webshell": 96,
    "http_exec": 92,
    "ssh_bruteforce": 88,
    "credential_access": 82,
    "data_collection": 78,
    "lateral": 72,
    "ssh_login": 66,
    "discovery": 42,
    "evasion": 38,
    "recon": 24,
}


def _lower(value) -> str:
    return str(value or "").lower()


def _counts(events, observation: dict | None) -> dict[str, int]:
    counts: dict[str, int] = {}
    obs_counts = (observation or {}).get("stage_counts") or {}
    if isinstance(obs_counts, dict) and obs_counts:
        counts = {str(k): int(v or 0) for k, v in obs_counts.items()}
    else:
        for e in events:
            stage = getattr(e, "stage", None) or "unknown"
            counts[stage] = counts.get(stage, 0) + 1
    return counts


def _ids(items, limit: int = 5) -> list[int]:
    out: list[int] = []
    for e in items:
        eid = getattr(e, "id", None)
        if isinstance(eid, int):
            out.append(eid)
        if len(out) >= limit:
            break
    return out


def identify(events, observation: dict | None = None) -> dict:
    """返回 attack_method / attack_method_principle / attack_techniques。"""
    events = list(events or [])
    counts = _counts(events, observation)
    eventids = [_lower(getattr(e, "eventid", "")) for e in events]
    event_types = [_lower(getattr(e, "event_type", "")) for e in events]

    techniques: list[dict] = []

    def add(code: str, name: str, principle: str, evidence: list | None = None) -> None:
        if any(t["code"] == code for t in techniques):
            return
        techniques.append({
            "code": code,
            "name": name,
            "principle": principle,
            "priority": _PRIORITY.get(code, 10),
            "evidence_ids": _ids(evidence or []),
        })

    family = families.describe(events)
    fam_code = family[0] if family else None
    auth_success = sum(1 for t in event_types if t == "auth_success")

    # 1. 具体利用链
    if fam_code == "fastjson" or any(eid.startswith("http.fastjson") for eid in eventids):
        matched = [e for e in events
                   if _lower(getattr(e, "eventid", "")).startswith("http.fastjson")
                   or any(m in _lower(getattr(e, "command", "")) + _lower(getattr(e, "raw", ""))
                          for m in ("fastjson", "@type", "autotype", "jdbcrowsetimpl", "templatesimpl"))]
        add("fastjson", "Fastjson 反序列化远程代码执行（RCE）",
            PRINCIPLE_FASTJSON, matched or events)

    webshell_events = [e for e, t, eid in zip(events, event_types, eventids)
                       if t == "webshell_access" or eid.startswith("http.webshell")]
    if webshell_events:
        add("webshell", "WebShell 访问与命令执行", PRINCIPLE_WEBSHELL, webshell_events)

    exec_events = [e for e, t, eid in zip(events, event_types, eventids)
                   if eid.startswith("http.exec") or t == "command_exec"]
    if exec_events:
        add("http_exec", "HTTP 接口命令执行（RCE）", PRINCIPLE_HTTP_EXEC, exec_events)

    # 2. SSH 攻击链
    brute_events = [e for e, t in zip(events, event_types)
                    if getattr(e, "stage", "") == "brute_force" or t == "auth_failure"]
    if counts.get("brute_force") or brute_events:
        if counts.get("initial_access") or auth_success:
            add("ssh_bruteforce", "SSH 口令爆破并成功登录",
                PRINCIPLE_SSH_BRUTE + "本次已出现登录成功，说明弱口令很可能已被猜中，攻击者获得了服务器 shell。",
                brute_events)
        else:
            add("ssh_bruteforce", "SSH 口令爆破", PRINCIPLE_SSH_BRUTE, brute_events)

    login_events = [e for e, t in zip(events, event_types)
                    if getattr(e, "stage", "") == "initial_access" or t == "auth_success"]
    if counts.get("initial_access") or auth_success:
        add("ssh_login", "SSH 有效账户/弱口令登录", PRINCIPLE_SSH_LOGIN, login_events)

    credential_events = [e for e in events
                         if getattr(e, "stage", "") == "credential_access"
                         or any(m in _lower(getattr(e, "command", "")) for m in (
                             ".env", "id_rsa", "id_dsa", "shadow", "credentials",
                             "database.yml", ".aws", ".ssh/"))]
    if counts.get("credential_access") or credential_events:
        add("credential_access", "敏感凭据读取（凭据窃取）", PRINCIPLE_CREDENTIAL, credential_events)

    collection_events = [e for e in events
                         if getattr(e, "stage", "") == "collection"
                         or any(m in _lower(getattr(e, "command", "")) for m in (
                             "mysqldump", "pg_dump", "tar ", "zip ", "scp ", ".sql", "find /"))]
    if counts.get("collection") or collection_events:
        add("data_collection", "数据发现与导出（数据窃取）", PRINCIPLE_COLLECTION, collection_events)

    lateral_events = [e for e in events
                      if getattr(e, "stage", "") == "lateral"
                      or ("ssh " in _lower(getattr(e, "command", ""))
                          and "@" in _lower(getattr(e, "command", "")))]
    if counts.get("lateral") or lateral_events:
        add("lateral", "SSH 横向移动", PRINCIPLE_LATERAL, lateral_events)

    # 3. 侦察 / 发现 / 痕迹清理
    if counts.get("discovery") or counts.get("execution"):
        add("discovery", "系统与网络环境探测", PRINCIPLE_DISCOVERY,
            [e for e in events if getattr(e, "stage", "") in ("discovery", "execution")])

    evasion_events = [e for e in events
                      if getattr(e, "stage", "") == "evasion"
                      or any(m in _lower(getattr(e, "command", "")) for m in (
                          "history -c", "/var/log", "rm -rf", "shred", "> /dev/null"))]
    if counts.get("evasion") or evasion_events:
        add("evasion", "日志与痕迹清理", PRINCIPLE_EVASION, evasion_events)

    recon_events = [e for e, t in zip(events, event_types)
                    if getattr(e, "stage", "") == "recon" or t == "client_fingerprint"]
    if counts.get("recon") or recon_events:
        add("recon", "SSH 探测与指纹识别", PRINCIPLE_RECON, recon_events)

    # 通用 Web 探测（没有命中具体利用链时）
    if not any(t["code"] in ("fastjson", "webshell", "http_exec") for t in techniques):
        web_events = [e for e, eid in zip(events, eventids)
                      if eid.startswith("http.") or getattr(e, "event_type", "") == "http_request"]
        if web_events:
            add("web_probe", "Web 接口探测", 
                "攻击者向 Web 接口发送探测请求或畸形参数，尝试寻找可被利用的入口；"
                "本段流量中尚未确认具体的命令执行或反序列化利用链。",
                web_events)

    techniques.sort(key=lambda t: t["priority"], reverse=True)

    # 选择最主要手段
    primary = None
    codes = {t["code"] for t in techniques}
    for code in ("fastjson", "webshell", "http_exec", "ssh_bruteforce",
                 "ssh_login", "credential_access", "data_collection", "lateral",
                 "discovery", "evasion", "recon", "web_probe"):
        if code in codes:
            primary = next(t for t in techniques if t["code"] == code)
            break
    if primary is None:
        return {
            "attack_method": "未识别到明确攻击手段",
            "attack_method_principle": (
                "这段流量中没有发现登录、命令执行、凭据读取或数据导出等明显攻击行为，"
                "可能是正常访问或仅做了连接层面的探测。"
            ),
            "attack_techniques": [],
        }

    return {
        "attack_method": primary["name"],
        "attack_method_principle": primary["principle"],
        "attack_techniques": techniques,
    }
