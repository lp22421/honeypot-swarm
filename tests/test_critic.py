"""校验 Agent 单元测试：重点验证"能否发现问题"。"""
from __future__ import annotations

import asyncio
import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace

from app.agents.base import AgentContext
from app.agents.critic import CriticAgent
from app.llm.client import FakeLLM

T0 = datetime(2026, 12, 10, 13, 0, 0)


def ev(id_, event_type, stage, severity, ts=None):
    return SimpleNamespace(
        id=id_, event_type=event_type, stage=stage, severity=severity,
        ts=ts or T0, command="", raw="", session_key="s1", src_ip="1.2.3.4", username="",
    )


# 一条"完美"链路：各阶段都有证据
OBS_GOOD = {
    "stage_path": ["recon", "initial_access", "discovery", "credential_access", "collection"],
    "stage_counts": {"recon": 10, "initial_access": 2, "discovery": 20,
                     "credential_access": 5, "collection": 2},
}
PROF_GOOD = {
    "intent": "data_theft", "confidence": 0.9,
    "predicted_next": ["将数据打包外传（C2 或网盘）"],
    "evidence": [{"event_id": 1}, {"event_id": 2}, {"event_id": 3}],
    "signals": {"sessions": 1},
}


class TestCritic(unittest.TestCase):
    def _run(self, obs, prof, events=None):
        ctx = AgentContext(session_id=1, events=events or [ev(i, "command", "discovery", 45) for i in range(10)],
                           llm=FakeLLM(), db=None)
        return asyncio.run(CriticAgent().run(ctx, observation=obs, profile=prof))

    def test_pass_on_consistent_chain(self):
        out = self._run(OBS_GOOD, PROF_GOOD)
        self.assertEqual(out["verdict"], "pass")
        self.assertEqual(out["adjusted_confidence"], out["original_confidence"])

    def test_reject_when_intent_unsupported(self):
        obs = {"stage_path": ["recon"], "stage_counts": {"recon": 5}}
        prof = {**PROF_GOOD, "intent": "data_theft"}
        out = self._run(obs, prof)
        codes = [i["code"] for i in out["issues"]]
        self.assertIn("INTENT_UNSUPPORTED", codes)
        self.assertEqual(out["verdict"], "reject")
        self.assertLess(out["adjusted_confidence"], out["original_confidence"])

    def test_warn_when_confidence_overclaims(self):
        prof = {**PROF_GOOD, "confidence": 0.95, "evidence": [{"event_id": 1}]}
        out = self._run(OBS_GOOD, prof)
        codes = [i["code"] for i in out["issues"]]
        self.assertIn("CONFIDENCE_OVERCLAIM", codes)
        self.assertEqual(out["verdict"], "warn")

    def test_prediction_overreach(self):
        obs = {"stage_path": ["recon", "initial_access"], "stage_counts": {"recon": 5, "initial_access": 1}}
        prof = {**PROF_GOOD, "intent": "brute_force", "predicted_next": ["使用窃取的凭据尝试横向登录"]}
        out = self._run(obs, prof)
        codes = [i["code"] for i in out["issues"]]
        self.assertIn("PREDICTION_OVERREACH", codes)

    def test_chain_gap_collection_without_login(self):
        obs = {"stage_path": ["recon", "collection"], "stage_counts": {"recon": 5, "collection": 1}}
        prof = {**PROF_GOOD}
        out = self._run(obs, prof)
        codes = [i["code"] for i in out["issues"]]
        self.assertIn("CHAIN_GAP", codes)
        self.assertEqual(out["verdict"], "reject")

    def test_insufficient_sample(self):
        out = self._run(OBS_GOOD, PROF_GOOD, events=[ev(1, "command", "discovery", 45)])
        codes = [i["code"] for i in out["issues"]]
        self.assertIn("INSUFFICIENT_SAMPLE", codes)

    def test_timeline_anomaly(self):
        events = [
            ev(1, "command", "collection", 88, ts=T0),
            ev(2, "auth_success", "initial_access", 85, ts=T0 + timedelta(minutes=5)),
        ] + [ev(i, "command", "discovery", 45, ts=T0) for i in range(3, 10)]
        out = self._run(OBS_GOOD, PROF_GOOD, events=events)
        codes = [i["code"] for i in out["issues"]]
        self.assertIn("TIMELINE_ANOMALY", codes)

    def test_multi_session_is_info_only(self):
        prof = {**PROF_GOOD, "signals": {"sessions": 7}}
        out = self._run(OBS_GOOD, prof)
        levels = {i["code"]: i["level"] for i in out["issues"]}
        self.assertEqual(levels.get("MULTI_SESSION"), "info")
        self.assertEqual(out["verdict"], "pass")  # info 不降级

    def test_confidence_never_below_floor(self):
        obs = {"stage_path": [], "stage_counts": {}}
        prof = {**PROF_GOOD, "intent": "data_theft", "confidence": 0.3,
                "predicted_next": ["将数据打包外传", "使用窃取的凭据尝试横向登录"]}
        out = self._run(obs, prof, events=[ev(1, "command", "unknown", 10)])
        self.assertGreaterEqual(out["adjusted_confidence"], 0.2)


if __name__ == "__main__":
    unittest.main()
