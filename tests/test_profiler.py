"""画像 Agent 单元测试。"""
from __future__ import annotations

import asyncio
import json
import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace

from app.agents.base import AgentContext
from app.agents.profiler import ProfilerAgent
from app.llm.client import FakeLLM

T0 = datetime(2026, 12, 10, 13, 0, 0)


def ev(id_, event_type, stage, severity, *, ts=None, cmd="", raw="", sk="s1",
       ip="1.2.3.4", user=""):
    return SimpleNamespace(
        id=id_, event_type=event_type, stage=stage, severity=severity,
        ts=ts or T0, command=cmd, raw=raw, session_key=sk, src_ip=ip, username=user,
    )


def banner(client: str) -> str:
    return json.dumps({"eventid": "cowrie.client.version", "version": client})


def scripted_session() -> list:
    """paramiko + 固定 1 秒间隔 + 15 条命令。"""
    cmds = ["uname -a", "whoami", "id", "cat /etc/passwd", "ls -la /",
            "cat /app/.env", "cat ~/.ssh/id_rsa", "cat /etc/hosts",
            "ip addr", "netstat -ant", "find / -name '*.sql'",
            "mysqldump -u root hr x", "history -c", "exit", "rm -rf /tmp/x"]
    out = [ev(0, "client_fingerprint", "recon", 15, raw=banner("SSH-2.0-paramiko_5.1.0"))]
    for i, c in enumerate(cmds):
        out.append(ev(i + 1, "command", "discovery", 45, ts=T0 + timedelta(seconds=i), cmd=c))
    return out


def human_session() -> list:
    """OpenSSH + 不规则间隔 + 打错字。"""
    return [
        ev(0, "client_fingerprint", "recon", 15, raw=banner("SSH-2.0-OpenSSH_9.5")),
        ev(1, "command", "discovery", 45, ts=T0, cmd="ls"),
        ev(2, "command", "discovery", 45, ts=T0 + timedelta(seconds=7), cmd="ls -la"),
        ev(3, "command", "credential_access", 80, ts=T0 + timedelta(seconds=22), cmd="cat /app/.env"),
        ev(4, "command", "credential_access", 80, ts=T0 + timedelta(seconds=51), cmd="cat /app/.evn\b\bnv"),
    ]


OBSERVATION = {
    "stage_path": ["recon", "brute_force", "initial_access", "discovery",
                   "credential_access", "collection", "evasion"],
    "stage_counts": {
        "recon": 43, "brute_force": 1, "initial_access": 4, "discovery": 33,
        "credential_access": 12, "collection": 3, "evasion": 3,
    },
}


class TestProfiler(unittest.TestCase):
    def _run(self, events, obs=None):
        ctx = AgentContext(session_id=1, events=events, llm=FakeLLM(), db=None)
        return asyncio.run(ProfilerAgent().run(ctx, observation=obs or OBSERVATION))

    def test_scripted_detected(self):
        out = self._run(scripted_session())
        self.assertEqual(out["attacker_type"], "scripted")
        self.assertGreaterEqual(out["signals"]["script_score"], 3)

    def test_human_detected(self):
        out = self._run(human_session())
        self.assertEqual(out["attacker_type"], "human")

    def test_intent_data_theft(self):
        out = self._run(scripted_session())
        self.assertEqual(out["intent"], "data_theft")

    def test_skill_high(self):
        out = self._run(scripted_session())
        self.assertEqual(out["skill_level"], "high")

    def test_prediction_non_empty(self):
        out = self._run(scripted_session())
        self.assertTrue(out["predicted_next"])
        self.assertLessEqual(len(out["predicted_next"]), 3)

    def test_evidence_present(self):
        out = self._run(scripted_session())
        self.assertTrue(out["evidence"])
        self.assertTrue(all(e["event_id"] >= 0 for e in out["evidence"]))

    def test_groups_by_session(self):
        """两个会话混合时，应选更可疑的那个做画像。"""
        quiet = [ev(100, "command", "recon", 5, sk="quiet", ip="9.9.9.9", cmd="ls")]
        noisy = scripted_session()
        out = self._run(quiet + noisy)
        self.assertEqual(out["signals"]["primary_src_ip"], "1.2.3.4")
        self.assertEqual(out["signals"]["sessions"], 2.0)
        self.assertEqual(out["attacker_type"], "scripted")

    def test_confidence_range(self):
        out = self._run(scripted_session())
        self.assertGreaterEqual(out["confidence"], 0.5)
        self.assertLessEqual(out["confidence"], 0.95)

    def test_merged_chain_analysis(self):
        out = self._run(scripted_session())
        self.assertTrue(out.get("chain_summary"))
        self.assertIn("攻击链：", out["chain_summary"])
        self.assertIn(out.get("risk_level"), ("high", "medium", "low", "review"))
        self.assertTrue(out.get("actions"))
        self.assertIn(out.get("verdict"), ("pass", "warn", "reject"))
        self.assertIn("iocs", out)
        self.assertIn("SSH 口令爆破", out["attack_method"])
        self.assertTrue(out["attack_method_principle"])
        self.assertTrue(out["attack_techniques"])


if __name__ == "__main__":
    unittest.main()
