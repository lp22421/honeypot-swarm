"""主会话下发任务（后台执行）与流程进度测试。"""
from __future__ import annotations

import asyncio
import json
import unittest
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import AttackerRun, EventRecord, MainTask, MainTaskRun, MainSessionMessage, SessionRecord
from app.agents.orchestrator import run_selection
from app.routers import main_sessions as ms
from app.services import agent_registry as reg


def make_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return engine


class FakeBackground:
    def __init__(self):
        self.tasks = []

    def add_task(self, fn, *args, **kwargs):
        self.tasks.append((fn, args))


class TestMainTask(unittest.TestCase):
    def setUp(self):
        self.engine = make_engine()
        self.Maker = sessionmaker(bind=self.engine)
        self._old_session_local = ms.SessionLocal
        ms.SessionLocal = self.Maker
        self.db = self.Maker()
        reg.seed_builtins(self.db)
        self.db.add(SessionRecord(id=1, name="s1", sensor="hp-01"))
        self.db.add(EventRecord(session_id=1, src_ip="1.1.1.1", stage="discovery",
                                eventid="cowrie.command.input", event_type="command",
                                severity=45, command="whoami", dedup_key="t1",
                                session_key="k1"))
        self.db.commit()
        self.user = SimpleNamespace(username="admin")

    def tearDown(self):
        self.db.close()
        ms.SessionLocal = self._old_session_local

    def _create_task(self, target, agents=None, command="检查"):
        conv = ms.create_session(None, self.db, self.user)
        bg = FakeBackground()
        task = ms.create_task(
            conv["id"],
            ms.TaskReq(agents=agents or ["observer"], command=command, target=target,
                       message="给观测 Agent 下发工作命令：检查"),
            bg, self.db, self.user)
        self.assertEqual(len(bg.tasks), 1)
        return conv, task

    def test_traffic_task_progress_and_messages(self):
        conv, task = self._create_task({"mode": "traffic", "src_ips": ["1.1.1.1"]})
        self.assertEqual(task["status"], "queued")
        self.assertEqual(task["runs"][0]["agent"], "observer")
        asyncio.run(ms._execute_task(task["id"]))

        db2 = self.Maker()
        try:
            t = db2.get(MainTask, task["id"])
            self.assertEqual(t.status, "done")
            runs = db2.query(MainTaskRun).filter_by(task_id=task["id"]).all()
            self.assertEqual(runs[0].status, "done")
            self.assertEqual(runs[0].progress, 100)
            self.assertTrue(runs[0].result)
            msgs = (db2.query(MainSessionMessage)
                    .filter_by(main_session_id=conv["id"]).order_by(MainSessionMessage.id).all())
            self.assertEqual([m.role for m in msgs], ["user"])
            self.assertIn("检查", msgs[0].text)
            self.assertIn("narrative", json.loads(runs[0].result))
        finally:
            db2.close()

        out = ms.get_task(task["id"], self.db, self.user)
        self.assertEqual(out["status"], "done")
        listed = ms.list_tasks(conv["id"], 10, self.db, self.user)
        self.assertEqual(listed[0]["id"], task["id"])

    def test_attacker_task_persists_agent_run(self):
        conv, task = self._create_task(
            {"mode": "attacker", "session_id": 1, "src_ip": "1.1.1.1"}, agents=["observer"])
        asyncio.run(ms._execute_task(task["id"]))
        self.db.expire_all()
        self.assertEqual(self.db.query(AttackerRun).count(), 1)
        t = self.db.get(MainTask, task["id"])
        self.assertEqual(t.status, "done")

    def test_unknown_agent_marked_error(self):
        conv, task = self._create_task({"mode": "traffic", "src_ips": ["1.1.1.1"]},
                                       agents=["nope"])
        asyncio.run(ms._execute_task(task["id"]))
        self.db.expire_all()
        tr = self.db.query(MainTaskRun).filter_by(task_id=task["id"]).first()
        self.assertEqual(tr.status, "error")

    def test_invalid_target_rejected(self):
        from app.core.errors import ApiError
        conv = ms.create_session(None, self.db, self.user)
        with self.assertRaises(ApiError):
            ms.create_task(conv["id"],
                           ms.TaskReq(agents=["observer"], target={"mode": "bad"}),
                           FakeBackground(), self.db, self.user)

    def test_selection_progress_callback(self):
        events = []
        asyncio.run(run_selection(self.db, agents=["observer"], src_ips=["1.1.1.1"],
                                  on_progress=lambda a, s, p: events.append((a, s, p))))
        self.assertIn(("observer", "done", 100), events)
        self.assertTrue(any(s == "running" for _, s, _ in events))


if __name__ == "__main__":
    unittest.main()

