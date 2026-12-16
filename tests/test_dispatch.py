"""主会话给分支 Agent 下发工作命令（instruction）测试。"""
from __future__ import annotations

import asyncio
import json
import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.agents.orchestrator import run_pipeline
from app.core.errors import ApiError
from app.db import Base
from app.models import EventRecord, SessionRecord
from app.routers.dispatch import DispatchRequest, dispatch
from app.services import agent_registry as reg


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


class TestDispatch(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        reg.seed_builtins(self.db)
        reg.create(self.db, "合规审查", task="检查合规", key="compliance")
        self.db.add(SessionRecord(id=1, name="t", sensor="hp-01"))
        self.db.add(EventRecord(session_id=1, src_ip="1.1.1.1", stage="discovery",
                                eventid="cowrie.command.input", event_type="command",
                                severity=45, command="whoami", ts=None,
                                dedup_key="d1", session_key="s1"))
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_instruction_recorded_in_result(self):
        runs = asyncio.run(run_pipeline(self.db, 1, "1.1.1.1", agents=["observer"],
                                        instruction="重点检查凭据访问阶段"))
        result = json.loads(runs[0].result)
        self.assertEqual(result["command"], "重点检查凭据访问阶段")
        self.assertEqual(runs[0].status, "done")

    def test_dispatch_endpoint_runs_selected(self):
        res = asyncio.run(dispatch(
            DispatchRequest(session_id=1, src_ip="1.1.1.1",
                            agents=["observer", "compliance"], command="先看命令流"),
            db=self.db, user=None))
        self.assertEqual([r["agent"] for r in res["runs"]], ["observer", "compliance"])
        self.assertEqual(res["command"], "先看命令流")
        self.assertTrue(all(r["status"] == "done" for r in res["runs"]))

    def test_empty_agents_uses_all_enabled(self):
        res = asyncio.run(dispatch(
            DispatchRequest(session_id=1, src_ip="1.1.1.1", agents=[], command=""),
            db=self.db, user=None))
        keys = [r["agent"] for r in res["runs"]]
        self.assertIn("observer", keys)
        self.assertIn("compliance", keys)
        self.assertIsNone(res["command"])

    def test_error_does_not_abort_remaining_agents(self):
        reg.delete(self.db, "designer")
        res = asyncio.run(dispatch(
            DispatchRequest(session_id=1, src_ip="1.1.1.1",
                            agents=["observer", "designer", "compliance"], command="检查"),
            db=self.db, user=None))
        by_agent = {r["agent"]: r for r in res["runs"]}
        self.assertEqual(by_agent["designer"]["status"], "error")
        self.assertEqual(by_agent["compliance"]["status"], "done")

    def test_missing_session_raises(self):
        with self.assertRaises(ApiError):
            asyncio.run(dispatch(DispatchRequest(session_id=999, agents=["observer"]),
                                 db=self.db, user=None))


if __name__ == "__main__":
    unittest.main()
