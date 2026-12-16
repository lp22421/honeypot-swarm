"""SSE 事件流工具测试（不启动网络服务）。"""
from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import EventRecord, SessionRecord
from app.services.event_stream import (
    fetch_events_after,
    sse_comment,
    sse_message,
    to_payload,
)


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def add_event(db, sid, i, cmd="ls"):
    db.add(EventRecord(
        session_id=sid, source="cowrie", sensor="hp-01", session_key="s1",
        eventid="cowrie.command.input", event_type="command", stage="discovery",
        severity=45, src_ip="1.2.3.4", username="", command=cmd, raw="{}",
        dedup_key=f"k{sid}-{i}",
        ts=datetime(2026, 12, 14, 10, 0, 0) + timedelta(seconds=i),
    ))
    db.commit()


class TestEventStream(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.db.add(SessionRecord(id=1, name="t", sensor="hp-01"))
        self.db.commit()
        for i in range(5):
            add_event(self.db, 1, i)

    def tearDown(self):
        self.db.close()

    def test_fetch_after_returns_newer_only(self):
        rows = fetch_events_after(self.db, 1, last_id=0)
        self.assertEqual(len(rows), 5)

        last = rows[-1].id
        rows2 = fetch_events_after(self.db, 1, last_id=last)
        self.assertEqual(rows2, [])

    def test_fetch_is_ordered_by_id(self):
        rows = fetch_events_after(self.db, 1, last_id=0)
        ids = [r.id for r in rows]
        self.assertEqual(ids, sorted(ids))

    def test_fetch_respects_limit(self):
        rows = fetch_events_after(self.db, 1, last_id=0, limit=2)
        self.assertEqual(len(rows), 2)

    def test_fetch_ignores_other_sessions(self):
        self.db.add(SessionRecord(id=2, name="other", sensor="hp-02"))
        self.db.commit()
        add_event(self.db, 2, 99)
        rows = fetch_events_after(self.db, 1, last_id=0)
        self.assertTrue(all(r.session_id == 1 for r in rows))

    def test_to_payload_shape(self):
        e = fetch_events_after(self.db, 1, 0)[0]
        p = to_payload(e)
        for key in ("id", "session_id", "event_type", "stage", "severity", "command", "ts"):
            self.assertIn(key, p)
        self.assertIsInstance(p["ts"], str)

    def test_sse_message_format(self):
        msg = sse_message("event", {"id": 1})
        self.assertTrue(msg.startswith("event: event\n"))
        self.assertIn('data: {"id": 1}', msg)
        self.assertTrue(msg.endswith("\n\n"))

    def test_sse_message_json_is_utf8(self):
        msg = sse_message("event", {"command": "卸载"})
        self.assertIn("卸载", msg)          # 不能被转义成 \uXXXX

    def test_heartbeat_is_comment(self):
        self.assertTrue(sse_comment().startswith(": "))


if __name__ == "__main__":
    unittest.main()


