"""
评测数据集：可复现的合成样本（固定随机种子）。

标签定义（与规则口径一致，但不依赖规则实现）：
  · 攻击者类型：scripted / human（由我们构造时决定）
  · 意图：data_theft / lateral_movement / credential_harvest / brute_force / reconnaissance
  · 技能：high / mid / low / unknown
  · 每条命令的阶段标签（人工给定的"应该是什么阶段"）

重要：合成数据只能衡量"规则与 Agent 在这类分布上的表现"，
不能代表真实世界分布；报告里会注明这一点。
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta

# 各阶段的命令池
CRED = [
    "cat /app/.env",
    "cat ~/.ssh/id_rsa",
    "cat /app/config/database.yml",
    "cat /etc/shadow",
    "ls -la /root/.ssh",
]
DISC = [
    "uname -a",
    "whoami",
    "ls -la /",
    "df -h",
    "cat /etc/passwd",
    "ps aux",
    "ip addr",
]
LATERAL = [
    "ssh deploy@10.10.20.11",
    "scp /tmp/dump.sql ops@10.10.20.12:/tmp/",
    "ssh root@10.0.0.5",
]
COLLECT = [
    "find / -name '*.sql'",
    "tar czf /tmp/backup.tgz /var/backups",
    "mysqldump -u root hr > /tmp/hr.sql",
    "zip -r /tmp/site.zip /var/www",
]
EVASION = [
    "history -c",
    "rm -f /tmp/backup.tgz",
    "> /var/log/auth.log",
]

# 难样本：语义上属于该阶段，但措辞不在规则关键词表里
HARD = {
    "discovery": [
        "hostname", "cat /proc/uptime", "w", "cat /proc/version", "arch",
    ],
    "credential_access": [
        "cat /root/.netrc", "find / -name 'id_rsa' -exec cat {} \\;", "grep -r password /var/www",
    ],
    "collection": [
        "mongodump --db hr", "git archive --format=tar HEAD", "rsync -a /var/backups/ /tmp/",
    ],
    "evasion": [
        "echo '' > ~/.bash_history", "docker system prune -af", "history -d 5",
    ],
    "lateral": [
        "nc 10.10.20.11 22", "socat TCP:10.10.20.11:22 -",
    ],
}

STAGE_OF = {
    **{c: "credential_access" for c in CRED},
    **{c: "discovery" for c in DISC},
    "ls -la /tm\b\bp": "discovery",   # 人工打错字，阶段仍是 discovery
    **{c: "lateral" for c in LATERAL},
    **{c: "collection" for c in COLLECT},
    **{c: "evasion" for c in EVASION},
}

SCRIPTED_BANNERS = ["SSH-2.0-paramiko_5.1.0", "SSH-2.0-libssh_0.9.6", "SSH-2.0-Go"]
HUMAN_BANNERS = ["SSH-2.0-OpenSSH_9.5", "SSH-2.0-OpenSSH_8.9p1"]

INTENTS = ["reconnaissance", "brute_force", "credential_harvest", "lateral_movement", "data_theft"]


@dataclass
class Sample:
    id: str
    attacker_type: str            # 标签
    intent: str                   # 标签
    skill: str                    # 标签
    client: str
    commands: list[tuple[str, str, bool]] = field(default_factory=list)  # (命令, 期望阶段, 是否难样本)
    auth: list[tuple[str, str]] = field(default_factory=list)       # (failed/success, 用户名)
    intervals: list[float] = field(default_factory=list)            # 命令间隔（秒）
    start: datetime = field(default_factory=datetime)

    @property
    def label_stages(self) -> set[str]:
        """该样本应出现的阶段（不含 recon/session）。"""
        stages = {stage for _c, stage, _h in self.commands if stage not in ("unknown", "recon", "session")}
        if any(kind == "failed" for kind, _ in self.auth):
            stages.add("brute_force")
        if any(kind == "success" for kind, _ in self.auth):
            stages.add("initial_access")
        return stages


def _pick_chain(rng: random.Random, intent: str) -> list[str]:
    """按意图生成命令序列（未标注阶段）。"""
    if intent == "reconnaissance":
        return rng.sample(DISC, rng.randint(2, 5))
    if intent == "brute_force":
        return rng.sample(DISC, rng.randint(1, 2))
    if intent == "credential_harvest":
        return (
            rng.sample(DISC, rng.randint(1, 3))
            + rng.sample(CRED, rng.randint(2, 4))
        )
    if intent == "lateral_movement":
        return (
            rng.sample(DISC, rng.randint(1, 2))
            + rng.sample(CRED, rng.randint(1, 2))
            + rng.sample(LATERAL, 1)
        )
    # data_theft
    return (
        rng.sample(DISC, rng.randint(1, 2))
        + rng.sample(CRED, rng.randint(1, 2))
        + rng.sample(COLLECT, rng.randint(2, 3))
        + rng.sample(EVASION, rng.randint(1, 2))
    )


def _auth_for(rng: random.Random, intent: str) -> list[tuple[str, str]]:
    if intent == "reconnaissance":
        return []
    if intent == "brute_force":
        auth = [("failed", "root") for _ in range(rng.randint(3, 8))]
        if rng.random() < 0.5:
            auth.append(("success", "root"))
        return auth
    return [("failed", "root"), ("success", "root")]


def _label_skill(stages: set[str]) -> str:
    """按真实阶段口径打技能标签（与 Agent 判定规则无关，只看事实）。"""
    if "collection" in stages or ("lateral" in stages and "credential_access" in stages):
        return "high"
    if "initial_access" in stages and "discovery" in stages:
        return "mid"
    if "brute_force" in stages:
        return "low"
    return "unknown"


def _intervals(rng: random.Random, attacker_type: str, n: int) -> list[float]:
    if attacker_type == "scripted":
        return [round(rng.uniform(0.12, 0.35), 2) for _ in range(n)]
    # 人工：间隔长且无规律
    return [round(rng.uniform(3, 45), 1) for _ in range(n)]


def make_samples(n: int, seed: int = 2026) -> list[Sample]:
    rng = random.Random(seed)
    samples: list[Sample] = []

    for i in range(n):
        attacker_type = "scripted" if i % 2 == 0 else "human"
        intent = INTENTS[i % len(INTENTS)]

        cmds = _pick_chain(rng, intent)

        # 人工操作者：偶尔敲错（带退格），偶尔重复命令
        if attacker_type == "human":
            if rng.random() < 0.7:
                cmds.insert(rng.randint(0, len(cmds)), "ls -la /tm\b\bp")
            if rng.random() < 0.4 and cmds:
                cmds.append(rng.choice(cmds))

        commands = [(c, STAGE_OF.get(c, "unknown"), False) for c in cmds]

        # 每 3 个样本混入一条「近义表述」难样本（措辞不在规则关键词里）
        if i % 3 == 0:
            hard_stage = rng.choice(list(HARD))
            hard_cmd = rng.choice(HARD[hard_stage])
            commands.append((hard_cmd, hard_stage, True))

        auth = _auth_for(rng, intent)

        # 技能标签按真实阶段计算（含 auth 产生的阶段）
        stages = {st for _c, st, _h in commands}
        if any(kind == "failed" for kind, _ in auth):
            stages.add("brute_force")
        if any(kind == "success" for kind, _ in auth):
            stages.add("initial_access")

        samples.append(Sample(
            id=f"s-{i:04d}",
            attacker_type=attacker_type,
            intent=intent,
            skill=_label_skill(stages),
            client=rng.choice(SCRIPTED_BANNERS if attacker_type == "scripted" else HUMAN_BANNERS),
            commands=commands,
            auth=auth,
            intervals=_intervals(rng, attacker_type, len(commands)),
            start=datetime(2026, 12, 1, 9, 0, 0) + timedelta(minutes=i),
        ))

    return samples


