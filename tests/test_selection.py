"""全流量选择（按时间 / IP）分析测试。"""
from __future__ import annotations

import asyncio
import unittest
from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.agents.orchestrator import query_traffic_events, run_selection
from app.core.errors import ApiError
from app.db import Base
from app.models import EventRecord, SessionRecord
from app.routers.dispatch import TrafficDispatchRequest, dispatch_traffic
from app.services import agent_registry as reg


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


T1 = datetime(2026, 12, 14, 10, 0)
T2 = datetime(2026, 12, 14, 10, 5)
T3 = datetime(2026, 12, 14, 12, 0)


class TestTrafficSelection(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        reg.seed_builtins(self.db)
        reg.create(self.db, "合规审查", task="检查合规", key="compliance")
        self.db.add_all([
            SessionRecord(id=1, name="s1", sensor="hp-01"),
            SessionRecord(id=2, name="s2", sensor="hp-01"),
        ])
        self.db.add_all([
            EventRecord(session_id=1, src_ip="1.1.1.1", stage="discovery",
                        eventid="cowrie.command.input", event_type="command",
                        severity=45, command="whoami", ts=T1, dedup_key="a1", session_key="k1"),
            EventRecord(session_id=1, src_ip="2.2.2.2", stage="collection",
                        eventid="cowrie.command.input", event_type="command",
                        severity=88, command="mysqldump x", ts=T2, dedup_key="b1", session_key="k2"),
            EventRecord(session_id=2, src_ip="1.1.1.1", stage="discovery",
                        eventid="cowrie.command.input", event_type="command",
                        severity=45, command="id", ts=T3, dedup_key="a2", session_key="k3"),
        ])
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_query_by_ip_across_sessions(self):
        evs = query_traffic_events(self.db, src_ips=["1.1.1.1"])
        self.assertEqual(len(evs), 2)
        self.assertEqual({e.session_id for e in evs}, {1, 2})

    def test_query_by_time_range(self):
        start = datetime(2026, 12, 14, 10, 2, tzinfo=timezone.utc)
        end = datetime(2026, 12, 14, 10, 10, tzinfo=timezone.utc)
        evs = query_traffic_events(self.db, start=start, end=end)
        self.assertEqual([e.command for e in evs], ["mysqldump x"])

    def test_query_by_session_and_ip(self):
        evs = query_traffic_events(self.db, session_id=2, src_ips=["1.1.1.1"])
        self.assertEqual(len(evs), 1)

    def test_run_selection_with_instruction(self):
        r = asyncio.run(run_selection(self.db, agents=["observer"], src_ips=["1.1.1.1"],
                                      instruction="重点看发现阶段"))
        self.assertEqual(r["events"], 2)
        self.assertEqual(r["runs"][0]["status"], "done")
        self.assertEqual(r["runs"][0]["result"]["command"], "重点看发现阶段")

    def test_run_selection_autocomputes_dependency(self):
        r = asyncio.run(run_selection(self.db, agents=["profiler"], src_ips=["2.2.2.2"]))
        self.assertEqual(r["events"], 1)
        self.assertEqual(len(r["runs"]), 1)
        self.assertEqual(r["runs"][0]["agent"], "profiler")
        self.assertEqual(r["runs"][0]["status"], "done")

    def test_run_selection_plotter_autocomputes_chain(self):
        r = asyncio.run(run_selection(self.db, agents=["designer"], src_ips=["2.2.2.2"]))
        self.assertEqual(r["runs"][0]["agent"], "designer")
        self.assertEqual(r["runs"][0]["status"], "done")
        self.assertTrue(r["runs"][0]["result"]["nodes"])
        self.assertTrue(r["runs"][0]["result"]["edges"])

    def test_run_selection_custom_agent(self):
        r = asyncio.run(run_selection(self.db, agents=["compliance"], src_ips=["1.1.1.1"]))
        self.assertEqual(r["runs"][0]["status"], "done")
        self.assertIn("narrative", r["runs"][0]["result"])

    def test_run_selection_no_events(self):
        r = asyncio.run(run_selection(self.db, agents=["observer"], src_ips=["9.9.9.9"]))
        self.assertEqual(r["events"], 0)
        self.assertEqual(r["runs"], [])

    def test_dispatch_traffic_endpoint(self):
        res = asyncio.run(dispatch_traffic(
            TrafficDispatchRequest(src_ips=["1.1.1.1"], agents=["observer"], command="检查"),
            db=self.db, user=None))
        self.assertEqual(res["events"], 2)
        self.assertEqual(res["runs"][0]["status"], "done")
        self.assertEqual(res["command"], "检查")

    def test_dispatch_traffic_no_match_raises(self):
        with self.assertRaises(ApiError):
            asyncio.run(dispatch_traffic(
                TrafficDispatchRequest(src_ips=["9.9.9.9"], agents=["observer"]),
                db=self.db, user=None))


    def test_query_and_select_by_event_ids(self):
        first = (self.db.query(EventRecord).filter_by(src_ip="1.1.1.1")
                 .order_by(EventRecord.id.asc()).first())
        evs = query_traffic_events(self.db, event_ids=[first.id])
        self.assertEqual([e.id for e in evs], [first.id])
        r = asyncio.run(run_selection(self.db, agents=["observer"], event_ids=[first.id]))
        self.assertEqual(r["events"], 1)

    def test_dispatch_traffic_event_ids(self):
        first = self.db.query(EventRecord).filter_by(src_ip="2.2.2.2").first()
        res = asyncio.run(dispatch_traffic(
            TrafficDispatchRequest(event_ids=[first.id], agents=["observer"]),
            db=self.db, user=None))
        self.assertEqual(res["events"], 1)


if __name__ == "__main__":
    unittest.main()
