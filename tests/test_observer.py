"""观测 Agent 单元测试（用假 LLM，不联网）。"""
from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace

from app.agents.base import AgentContext
from app.agents.observer import ObserverAgent
from app.llm.client import FakeLLM


def ev(id_: int, stage: str, event_type: str, severity: int,
       command: str = "", username: str = "") -> SimpleNamespace:
    """构造一个 EventRecord 的替身（只用到这几个属性）。"""
    return SimpleNamespace(
        id=id_, stage=stage, event_type=event_type, severity=severity,
        command=command, username=username, ts=None,
    )


SAMPLE = [
    ev(1, "recon", "session_start", 5),
    ev(2, "recon", "client_fingerprint", 15),
    ev(3, "brute_force", "auth_failure", 40, username="root"),
    ev(4, "initial_access", "auth_success", 85, username="root"),
    ev(5, "discovery", "command", 45, command="uname -a"),
    ev(6, "credential_access", "command", 80, command="cat /app/.env"),
    ev(7, "collection", "command", 88, command="find / -name '*.sql'"),
    ev(8, "evasion", "command", 70, command="history -c"),
]


class TestObserver(unittest.TestCase):
    def _run(self, events):
        ctx = AgentContext(session_id=1, events=events, llm=FakeLLM(), db=None)
        return asyncio.run(ObserverAgent().run(ctx))

    def test_stage_path_follows_chain_order(self):
        out = self._run(SAMPLE)
        self.assertEqual(
            out["stage_path"],
            ["recon", "brute_force", "initial_access", "discovery",
             "credential_access", "collection", "evasion"],
        )

    def test_recon_not_in_findings(self):
        out = self._run(SAMPLE)
        stages = [f["stage"] for f in out["findings"]]
        self.assertNotIn("recon", stages)
        # 除 recon 外每个阶段一条
        self.assertEqual(len(out["findings"]), 6)

    def test_findings_have_evidence(self):
        out = self._run(SAMPLE)
        for f in out["findings"]:
            self.assertTrue(f["evidence"], f"{f['stage']} 缺少证据")
            self.assertTrue(all(e["event_id"] > 0 for e in f["evidence"]))

    def test_confidence_in_range_and_high_risk(self):
        out = self._run(SAMPLE)
        self.assertGreaterEqual(out["confidence"], 0.8)
        self.assertLessEqual(out["confidence"], 0.95)

    def test_empty_session_is_low_confidence(self):
        out = self._run([])
        self.assertEqual(out["stage_path"], [])
        self.assertEqual(out["confidence"], 0.0)

    def test_narrative_mentions_chain(self):
        out = self._run(SAMPLE)
        self.assertIn("初始访问", out["narrative"])
        self.assertIn("凭据访问", out["narrative"])

    def test_provider_is_fake(self):
        out = self._run(SAMPLE)
        self.assertEqual(out["provider"], "fake")


if __name__ == "__main__":
    unittest.main()
