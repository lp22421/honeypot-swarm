"""攻击者聚合 + 攻击者级流水线测试。"""
from __future__ import annotations

import asyncio
import unittest
from datetime import datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.agents.orchestrator import run_agent
from app.db import Base
from app.models import AttackerRun, EventRecord, SessionRecord
from app.services import attackers as svc


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


T0 = datetime(2026, 12, 14, 10, 0, 0)


class TestAttackType(unittest.TestCase):
    def test_collection_is_data_theft(self):
        code, label = svc.infer_attack_type({"recon": 5, "collection": 2})
        self.assertEqual(code, "data_theft")
        self.assertIn("数据窃取", label)

    def test_lateral(self):
        self.assertEqual(svc.infer_attack_type({"lateral": 1})[0], "lateral_movement")

    def test_credential(self):
        self.assertEqual(svc.infer_attack_type({"credential_access": 2})[0], "credential_harvest")

    def test_bruteforce_success(self):
        code, label = svc.infer_attack_type({"brute_force": 3, "initial_access": 1})
        self.assertEqual(code, "brute_force_success")
        self.assertIn("成功登录", label)

    def test_bruteforce_failed(self):
        self.assertEqual(svc.infer_attack_type({"brute_force": 3})[0], "brute_force")

    def test_recon_only(self):
        self.assertEqual(svc.infer_attack_type({"recon": 2})[0], "handshake")

    def test_discovery(self):
        self.assertEqual(svc.infer_attack_type({"discovery": 2})[0], "recon_discovery")

    def test_empty(self):
        self.assertEqual(svc.infer_attack_type({})[0], "unknown")


class TestAttackersService(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.db.add(SessionRecord(id=1, name="t", sensor="hp-01"))
        self.db.commit()
        rows = [
            ("1.1.1.1", "recon", "session_start", "session", 5, "", "k1"),
            ("1.1.1.1", "discovery", "command", "command", 45, "whoami", "k2"),
            ("2.2.2.2", "recon", "session_start", "session_start", 5, "", "k3"),
            ("2.2.2.2", "collection", "command", "command", 88, "mysqldump x", "k4"),
            ("2.2.2.2", "evasion", "command", "command", 70, "history -c", "k5"),
        ]
        for i, (ip, stage, eid, etype, sev, cmd, key) in enumerate(rows):
            self.db.add(EventRecord(
                session_id=1, src_ip=ip, stage=stage, eventid=eid, event_type=etype,
                severity=sev, command=cmd, ts=T0, dedup_key=key, session_key=f"s{i % 2}",
            ))
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_groups_by_ip(self):
        rows = svc.list_attackers(self.db, 1)
        ips = {r["src_ip"] for r in rows}
        self.assertEqual(ips, {"1.1.1.1", "2.2.2.2"})

    def test_attack_labels(self):
        rows = {r["src_ip"]: r for r in svc.list_attackers(self.db, 1)}
        self.assertEqual(rows["1.1.1.1"]["attack_type"], "recon_discovery")
        self.assertEqual(rows["2.2.2.2"]["attack_type"], "data_theft")

    def test_chain_excludes_session_stage(self):
        rows = {r["src_ip"]: r for r in svc.list_attackers(self.db, 1)}
        stages = [c["stage"] for c in rows["2.2.2.2"]["chain"]]
        self.assertNotIn("session", stages)
        self.assertEqual(stages, ["recon", "collection", "evasion"])

    def test_sorted_by_risk(self):
        rows = svc.list_attackers(self.db, 1)
        self.assertEqual(rows[0]["src_ip"], "2.2.2.2")   # 高风险在前

    def test_severity_and_counts(self):
        rows = {r["src_ip"]: r for r in svc.list_attackers(self.db, 1)}
        self.assertEqual(rows["2.2.2.2"]["max_severity"], 88)
        self.assertEqual(rows["2.2.2.2"]["commands"], 2)

    def test_events_of(self):
        evs = svc.events_of(self.db, 1, "2.2.2.2")
        self.assertEqual(len(evs), 3)
        self.assertTrue(all(e.src_ip == "2.2.2.2" for e in evs))


class TestTrafficClassification(unittest.TestCase):
    """先分类（攻击行为 vs 正常流量），再按 IP 整合成攻击链。"""

    def setUp(self):
        self.db = make_db()
        self.db.add(SessionRecord(id=1, name="t", sensor="hp-01"))
        # 正常业务：纯 HTTP 请求
        for i in range(2):
            self.db.add(EventRecord(session_id=1, src_ip="10.0.0.5", stage="recon",
                                    eventid="http.request", event_type="http_request",
                                    severity=15, ts=T0, dedup_key=f"n{i}", session_key="10.0.0.5"))
        # 攻击者：探测 + fastjson 利用
        self.db.add(EventRecord(session_id=1, src_ip="203.0.113.50", stage="recon",
                                eventid="http.request", event_type="http_request",
                                severity=15, ts=T0, dedup_key="f1", session_key="203.0.113.50"))
        self.db.add(EventRecord(session_id=1, src_ip="203.0.113.50", stage="initial_access",
                                eventid="http.fastjson.autotype", event_type="exploit_attempt",
                                severity=80, ts=T0, dedup_key="f2", session_key="203.0.113.50"))
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_is_attack_event(self):
        from types import SimpleNamespace
        benign = SimpleNamespace(event_type="http_request", stage="recon", eventid="http.request")
        attack = SimpleNamespace(event_type="exploit_attempt", stage="recon", eventid="x")
        self.assertFalse(svc.is_attack_event(benign))
        self.assertTrue(svc.is_attack_event(attack))

    def test_benign_traffic_not_an_attack(self):
        rows = {r["src_ip"]: r for r in svc.list_attackers(self.db, 1)}
        b = rows["10.0.0.5"]
        self.assertFalse(b["is_attack"])
        self.assertEqual(b["chain"], [])
        self.assertEqual(b["attack_events"], 0)
        self.assertEqual(b["normal_events"], 2)

    def test_attack_chain_from_attack_events(self):
        rows = {r["src_ip"]: r for r in svc.list_attackers(self.db, 1)}
        a = rows["203.0.113.50"]
        self.assertTrue(a["is_attack"])
        self.assertEqual(a["attack_events"], 1)
        self.assertEqual(a["normal_events"], 1)
        self.assertTrue(a["chain"])
        self.assertEqual(a["attack_label"], "Fastjson 反序列化攻击")


class TestAttackerScopedRun(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        from app.services import agent_registry as reg
        reg.seed_builtins(self.db)
        self.db.add(SessionRecord(id=1, name="t", sensor="hp-01"))
        self.db.commit()
        # 攻击者 A：只有 discovery
        self.db.add(EventRecord(session_id=1, src_ip="1.1.1.1", stage="discovery",
                                eventid="cowrie.command.input", event_type="command",
                                severity=45, command="whoami", ts=T0,
                                dedup_key="a1", session_key="s1"))
        # 攻击者 B：有 collection
        self.db.add(EventRecord(session_id=1, src_ip="2.2.2.2", stage="collection",
                                eventid="cowrie.command.input", event_type="command",
                                severity=88, command="mysqldump x", ts=T0,
                                dedup_key="b1", session_key="s2"))
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_observer_scoped_to_ip(self):
        run = asyncio.run(run_agent(self.db, 1, "observer", "1.1.1.1"))
        self.assertEqual(run.status, "done")
        import json
        result = json.loads(run.result)
        self.assertIn("discovery", result["stage_path"])
        self.assertNotIn("collection", result["stage_path"])

    def test_run_stored_in_attacker_runs(self):
        asyncio.run(run_agent(self.db, 1, "observer", "1.1.1.1"))
        rows = self.db.query(AttackerRun).all()
        self.assertTrue(any(r.src_ip == "1.1.1.1" and r.agent == "observer" for r in rows))

    def test_session_level_run_unaffected(self):
        run = asyncio.run(run_agent(self.db, 1, "observer"))
        import json
        result = json.loads(run.result)
        self.assertIn("collection", result["stage_path"])
        self.assertIn("discovery", result["stage_path"])

    def test_unknown_ip_runs_empty(self):
        run = asyncio.run(run_agent(self.db, 1, "observer", "9.9.9.9"))
        self.assertEqual(run.status, "error")
        self.assertIn("没有事件", run.summary)


if __name__ == "__main__":
    unittest.main()
