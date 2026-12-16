"""主会话（多会话管理）测试。"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.errors import ApiError
from app.db import Base
from app.models import MainSessionMessage
from app.routers import main_sessions as ms


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


USER = SimpleNamespace(username="admin")


class TestMainSessions(unittest.TestCase):
    def setUp(self):
        self.db = make_db()

    def tearDown(self):
        self.db.close()

    def test_create_list_get(self):
        s = ms.create_session(None, self.db, USER)
        self.assertEqual(s["title"], "新会话")
        self.assertEqual(s["created_by"], "admin")
        rows = ms.list_sessions(None, self.db, USER)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["message_count"], 0)
        detail = ms.get_session(s["id"], self.db, USER)
        self.assertEqual(detail["messages"], [])
        self.assertIsNone(detail["target"])

    def test_patch_title_and_target(self):
        s = ms.create_session(ms.CreateReq(title="分析 203.0.113.50"), self.db, USER)
        self.assertEqual(s["title"], "分析 203.0.113.50")
        target = {"mode": "traffic", "selection": {"src_ips": ["203.0.113.50"], "count": 10}}
        ms.patch_session(s["id"], ms.PatchReq(title="改名", target=target), self.db, USER)
        detail = ms.get_session(s["id"], self.db, USER)
        self.assertEqual(detail["session"]["title"], "改名")
        self.assertEqual(detail["target"], target)

        ms.patch_session(s["id"], ms.PatchReq(target=None), self.db, USER)
        self.assertIsNone(ms.get_session(s["id"], self.db, USER)["target"])

    def test_messages_persist_in_order(self):
        s = ms.create_session(None, self.db, USER)
        ms.add_message(s["id"], ms.MessageReq(role="user", text="导入流量", meta="GET /api/events"),
                       self.db, USER)
        ms.add_message(s["id"], ms.MessageReq(role="ai", text="观测结果", meta="观测 Agent · done"),
                       self.db, USER)
        detail = ms.get_session(s["id"], self.db, USER)
        self.assertEqual([m["text"] for m in detail["messages"]], ["导入流量", "观测结果"])
        self.assertEqual(detail["messages"][1]["meta"], "观测 Agent · done")
        rows = ms.list_sessions(None, self.db, USER)
        self.assertEqual(rows[0]["message_count"], 2)

    def test_delete_removes_messages(self):
        s = ms.create_session(None, self.db, USER)
        ms.add_message(s["id"], ms.MessageReq(text="x"), self.db, USER)
        ms.delete_session(s["id"], self.db, USER)
        with self.assertRaises(ApiError):
            ms.get_session(s["id"], self.db, USER)
        self.assertEqual(self.db.scalars(select(MainSessionMessage)).all(), [])

    def test_missing_session_raises(self):
        with self.assertRaises(ApiError):
            ms.get_session(999, self.db, USER)
        with self.assertRaises(ApiError):
            ms.add_message(999, ms.MessageReq(text="x"), self.db, USER)

    def test_role_fallback(self):
        s = ms.create_session(None, self.db, USER)
        m = ms.add_message(s["id"], ms.MessageReq(role="hacker", text="x"), self.db, USER)
        self.assertEqual(m["role"], "user")


if __name__ == "__main__":
    unittest.main()

