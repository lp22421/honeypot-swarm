"""Agent 注册表与选择性下发测试。"""
from __future__ import annotations

import asyncio
import json
import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.agents.orchestrator import run_pipeline
from app.db import Base
from app.models import AgentDef, EventRecord, SessionRecord
from app.services import agent_registry as reg


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


class TestRegistry(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        reg.seed_builtins(self.db)

    def tearDown(self):
        self.db.close()

    def test_seed_creates_three_and_is_idempotent(self):
        self.assertEqual(len(reg.list_agents(self.db)), 3)
        reg.seed_builtins(self.db)
        self.assertEqual(len(reg.list_agents(self.db)), 3)

    def test_enabled_keys_ordered(self):
        self.assertEqual(reg.enabled_keys(self.db),
                         ["observer", "profiler", "designer"])

    def test_seed_removes_retired_builtins(self):
        self.db.add(AgentDef(key="critic", name="校验 Agent", kind="builtin", enabled=1))
        self.db.add(AgentDef(key="intel", name="情报 Agent", kind="builtin", enabled=1))
        self.db.commit()
        reg.seed_builtins(self.db)
        self.assertIsNone(reg.get(self.db, "critic"))
        self.assertIsNone(reg.get(self.db, "intel"))
        self.assertEqual(len(reg.list_agents(self.db)), 3)

    def test_create_custom(self):
        a = reg.create(self.db, "合规审查", description="d", task="t", model="fast", key="compliance")
        self.assertEqual(a.key, "compliance")
        self.assertEqual(a.kind, "custom")
        self.assertIn("compliance", reg.enabled_keys(self.db))

    def test_auto_key_for_chinese_name(self):
        a = reg.create(self.db, "审计助手", task="看审计")
        self.assertTrue(a.key.startswith("custom"))

    def test_disable_custom(self):
        reg.create(self.db, "x", key="xagent")
        reg.update(self.db, "xagent", {"enabled": False})
        self.assertNotIn("xagent", reg.enabled_keys(self.db))

    def test_delete_custom(self):
        reg.create(self.db, "y", key="yagent")
        self.assertTrue(reg.delete(self.db, "yagent"))
        self.assertIsNone(reg.get(self.db, "yagent"))

    def test_delete_builtin_is_real(self):
        self.assertTrue(reg.delete(self.db, "designer"))
        self.assertIsNone(reg.get(self.db, "designer"))
        self.assertNotIn("designer", reg.enabled_keys(self.db))

    def test_restore_builtins_after_delete(self):
        reg.delete(self.db, "designer")
        added = reg.restore_builtins(self.db)
        self.assertEqual(added, ["designer"])
        self.assertIsNotNone(reg.get(self.db, "designer"))
        self.assertEqual(reg.restore_builtins(self.db), [])

    def test_unknown_delete_returns_false(self):
        self.assertFalse(reg.delete(self.db, "nope"))


class TestSelectiveRun(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        reg.seed_builtins(self.db)
        self.db.add(SessionRecord(id=1, name="t", sensor="hp-01"))
        self.db.add(EventRecord(session_id=1, src_ip="1.1.1.1", stage="discovery",
                                eventid="cowrie.command.input", event_type="command",
                                severity=45, command="whoami", ts=None,
                                dedup_key="k1", session_key="s1"))
        self.db.commit()
        reg.create(self.db, "合规审查", task="检查合规", key="compliance")

    def tearDown(self):
        self.db.close()

    def test_run_only_selected_agents(self):
        runs = asyncio.run(run_pipeline(self.db, 1, "1.1.1.1", agents=["observer", "compliance"]))
        self.assertEqual([r.agent for r in runs], ["observer", "compliance"])
        self.assertEqual(runs[0].status, "done")

    def test_custom_agent_result_shape(self):
        runs = asyncio.run(run_pipeline(self.db, 1, "1.1.1.1", agents=["compliance"]))
        result = json.loads(runs[0].result)
        self.assertEqual(result["agent"], "compliance")
        self.assertIn("narrative", result)

    def test_unknown_agent_errors(self):
        runs = asyncio.run(run_pipeline(self.db, 1, "1.1.1.1", agents=["nope"]))
        self.assertEqual(runs[0].status, "error")

    def test_disabled_agent_excluded_when_all(self):
        reg.update(self.db, "designer", {"enabled": False})
        runs = asyncio.run(run_pipeline(self.db, 1, "1.1.1.1"))
        keys = [r.agent for r in runs]
        self.assertNotIn("designer", keys)
        self.assertIn("compliance", keys)

    def test_deleted_agent_is_not_runnable(self):
        reg.delete(self.db, "observer")
        runs = asyncio.run(run_pipeline(self.db, 1, "1.1.1.1", agents=["observer"]))
        self.assertEqual(runs[0].status, "error")

    def test_profiler_runs_without_deleted_observer(self):
        reg.delete(self.db, "observer")
        runs = asyncio.run(run_pipeline(self.db, 1, "1.1.1.1", agents=["profiler"]))
        self.assertEqual(runs[0].status, "done")


if __name__ == "__main__":
    unittest.main()
