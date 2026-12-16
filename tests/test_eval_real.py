"""真实日志标注与评测测试。"""
from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.eval.real import evaluate_real, load_labels
from app.models import EventRecord, SessionRecord

LABELS = load_labels()


class TestRealLabels(unittest.TestCase):
    def test_two_sessions(self):
        self.assertEqual(len(LABELS["sessions"]), 2)

    def test_each_session_has_type_and_commands(self):
        for s in LABELS["sessions"]:
            self.assertIn(s["attacker_type"], ("scripted", "human"))
            self.assertTrue(s["commands"])
            self.assertIn("intent", s)

    def test_commands_have_cmd_and_stage(self):
        for s in LABELS["sessions"]:
            for c in s["commands"]:
                self.assertTrue(c["cmd"])
                self.assertIn(c["stage"], (
                    "recon", "brute_force", "initial_access", "discovery",
                    "credential_access", "lateral", "collection", "evasion",
                    "execution", "unknown",
                ))

    def test_label_counts_match_capture(self):
        counts = sorted(len(s["commands"]) for s in LABELS["sessions"])
        self.assertEqual(counts, [7, 8])


class TestRealEval(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                               poolclass=StaticPool)
        Base.metadata.create_all(engine)
        self.db = sessionmaker(bind=engine)()
        self.db.add(SessionRecord(id=2, name="t", sensor="hp-02"))
        self.db.commit()

        t = datetime(2026, 12, 14, 10, 0, 0)
        for s in LABELS["sessions"]:
            banner = ("SSH-2.0-paramiko_5.1.0" if s["attacker_type"] == "scripted"
                      else "SSH-2.0-OpenSSH_9.5")
            gap = 0.3 if s["attacker_type"] == "scripted" else 10.0
            self.db.add(EventRecord(
                session_id=2, session_key=s["session_key"], eventid="cowrie.session.connect",
                event_type="session_start", stage="recon", severity=5,
                ts=t, dedup_key=f"k-start-{s['session_key']}", src_ip="172.20.0.3",
            ))
            self.db.add(EventRecord(
                session_id=2, session_key=s["session_key"], eventid="cowrie.client.version",
                event_type="client_fingerprint", stage="recon", severity=15,
                raw=json.dumps({"version": banner}),
                ts=t + timedelta(seconds=1),
                dedup_key=f"k-banner-{s['session_key']}", src_ip="172.20.0.3",
            ))
            self.db.add(EventRecord(
                session_id=2, session_key=s["session_key"], eventid="cowrie.login.success",
                event_type="auth_success", stage="initial_access", severity=85,
                username="root", ts=t + timedelta(seconds=2),
                dedup_key=f"k-auth-{s['session_key']}", src_ip="172.20.0.3",
            ))
            for i, c in enumerate(s["commands"]):
                self.db.add(EventRecord(
                    session_id=2, session_key=s["session_key"],
                    eventid="cowrie.command.input", event_type="command",
                    stage="unknown", severity=45, command=c["cmd"],
                    ts=t + timedelta(seconds=3 + i * gap),
                    dedup_key=f"k-{s['session_key']}-{i}", src_ip="172.20.0.3",
                ))
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_evaluate_returns_metrics(self):
        r = evaluate_real(2, db=self.db)
        self.assertEqual(r["sessions"], 2)
        self.assertEqual(r["commands"], 15)
        self.assertTrue(0 <= r["command_stage"]["accuracy"] <= 1)
        self.assertTrue(0 <= r["attacker_type"]["accuracy"] <= 1)
        self.assertEqual(len(r["per_session"]), 2)

    def test_low_command_accuracy_is_reported_with_errors(self):
        r = evaluate_real(2, db=self.db)
        # 新措辞未覆盖时会有错误清单
        if r["command_stage"]["accuracy"] < 1.0:
            self.assertTrue(r["command_stage"]["errors"])
            e = r["command_stage"]["errors"][0]
            self.assertIn("gold", e)
            self.assertIn("pred", e)

    def test_attacker_type_detected(self):
        r = evaluate_real(2, db=self.db)
        self.assertEqual(r["attacker_type"]["accuracy"], 1.0)


if __name__ == "__main__":
    unittest.main()

