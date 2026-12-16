"""攻击链意图绘图 Agent 单元测试。"""
from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace

from app.agents.base import AgentContext
from app.agents.plotter import IntentPlotAgent
from app.llm.client import FakeLLM


def ev(i, stage, severity, *, cmd="", ip="1.2.3.4"):
    return SimpleNamespace(
        id=i, stage=stage, severity=severity, command=cmd, src_ip=ip,
        event_type="command", ts=None, raw="", session_key="s1", username="",
    )


OBSERVATION = {
    "stage_path": ["recon", "initial_access", "discovery", "credential_access", "collection"],
    "stage_counts": {"recon": 3, "initial_access": 1, "discovery": 4,
                     "credential_access": 2, "collection": 1},
    "findings": [
        {"stage": "recon", "title": "扫描与指纹识别"},
        {"stage": "credential_access", "title": "读取凭据文件"},
    ],
}

PROFILE = {
    "intent": "data_theft",
    "intent_label": "数据窃取",
    "risk_level": "high",
    "risk_label": "高",
    "confidence": 0.85,
    "predicted_next": ["将数据打包外传（C2 或网盘）"],
    "signals": {"primary_src_ip": "203.0.113.50"},
}


class TestPlotter(unittest.TestCase):
    def _run(self, events, obs=None, prof=None):
        ctx = AgentContext(session_id=1, events=events, llm=FakeLLM(), db=None)
        return asyncio.run(IntentPlotAgent().run(
            ctx, observation=obs if obs is not None else OBSERVATION,
            profile=prof if prof is not None else PROFILE))

    def test_graph_has_source_chain_and_intent(self):
        events = [
            ev(1, "recon", 10, cmd="nmap -sV 172.20.0.3"),
            ev(2, "initial_access", 70, cmd="ssh root@172.20.0.3"),
            ev(3, "discovery", 45, cmd="uname -a"),
            ev(4, "credential_access", 80, cmd="cat /app/.env"),
            ev(5, "collection", 90, cmd="mysqldump -u root hr x"),
        ]
        out = self._run(events)
        self.assertEqual(out["agent"], "designer")
        ids = [n["id"] for n in out["nodes"]]
        self.assertEqual(ids[0], "source")
        self.assertEqual(ids[-1], "intent")
        self.assertEqual(len(ids), len(OBSERVATION["stage_path"]) + 2)
        stages = [n["stage"] for n in out["nodes"] if n["kind"] == "stage"]
        self.assertEqual(stages, OBSERVATION["stage_path"])
        self.assertIn("数据窃取", out["nodes"][-1]["label"])
        self.assertEqual(out["source_ip"], "203.0.113.50")
        self.assertEqual(len(out["edges"]), len(out["nodes"]) - 1)
        self.assertIn("最终意图", out["narrative"])
        self.assertEqual(out["risk_level"], "high")
        self.assertIn("<svg", out["svg"])
        self.assertIn("攻击链意图图", out["svg"])
        self.assertIn("数据窃取", out["svg"])
        self.assertIn("marker-end", out["svg"])

    def test_stage_nodes_have_intent_and_commands(self):
        events = [ev(1, "credential_access", 80, cmd="cat /app/.env")]
        out = self._run(events)
        node = next(n for n in out["nodes"] if n["stage"] == "credential_access")
        self.assertTrue(node["intent"])
        self.assertIn("cat /app/.env", node["commands"])

    def test_no_stages_still_plots_source_to_intent(self):
        events = [ev(1, "recon", 10, cmd="ls")]
        out = self._run(events, obs={"stage_path": [], "stage_counts": {}}, prof=PROFILE)
        self.assertEqual([n["id"] for n in out["nodes"]], ["source", "intent"])
        self.assertEqual(len(out["edges"]), 1)
        self.assertIn("未识别到明确", out["narrative"])


    def test_ensure_graph_svg_for_legacy_result(self):
        from app.agents.flowchart import ensure_graph_svg
        out = self._run([ev(1, "credential_access", 80, cmd="cat /app/.env")])
        legacy = {k: v for k, v in out.items() if k != "svg"}
        fixed = ensure_graph_svg(legacy)
        self.assertIn("<svg", fixed["svg"])


if __name__ == "__main__":
    unittest.main()
