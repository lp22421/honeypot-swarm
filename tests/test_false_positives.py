"""误报识别测试。"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from app.services.false_positives import benign_reason


def ev(etype, stage, sev, eventid, src="10.0.0.5"):
    return SimpleNamespace(event_type=etype, stage=stage, severity=sev,
                           eventid=eventid, raw="", command="", src_ip=src)


ATK_BENIGN = {"stage_counts": {"recon": 8}, "attack_label": "连接侦察（无命令）"}
ATK_ATTACK = {"stage_counts": {"recon": 8, "collection": 2}, "attack_label": "数据窃取型攻击"}

HTTP_EVENTS = [ev("http_request", "recon", 15, "http.request") for _ in range(8)]


class TestFalsePositives(unittest.TestCase):
    def test_http_business_flagged(self):
        reason = benign_reason(ATK_BENIGN, HTTP_EVENTS)
        self.assertIsNotNone(reason)
        self.assertIn("HTTP", reason)

    def test_attack_stage_not_flagged(self):
        self.assertIsNone(benign_reason(ATK_ATTACK, HTTP_EVENTS))

    def test_exploit_event_not_flagged(self):
        events = HTTP_EVENTS + [ev("exploit_attempt", "recon", 20, "http.fastjson.autotype")]
        self.assertIsNone(benign_reason(ATK_BENIGN, events))

    def test_auth_events_not_flagged(self):
        events = HTTP_EVENTS + [ev("auth_success", "recon", 20, "http.request")]
        self.assertIsNone(benign_reason(ATK_BENIGN, events))

    def test_high_severity_not_flagged(self):
        events = [ev("http_request", "recon", 85, "http.request")]
        self.assertIsNone(benign_reason(ATK_BENIGN, events))

    def test_handshake_only_flagged_lower_confidence(self):
        events = [ev("session_start", "recon", 5, "cowrie.session.connect")]
        reason = benign_reason(ATK_BENIGN, events)
        self.assertIsNotNone(reason)
        self.assertIn("握手", reason)

    def test_empty_events_not_flagged(self):
        self.assertIsNone(benign_reason(ATK_BENIGN, []))


if __name__ == "__main__":
    unittest.main()
