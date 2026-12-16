"""解析与归一化的单元测试（标准库 unittest，无额外依赖）。

运行：
    docker exec deceptionops-api python -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import unittest
from datetime import datetime

from app.collectors.parse import (
    infer_stage,
    make_dedup_key,
    normalize,
    parse_ts,
    severity_for,
    summarize,
)


class TestInferStage(unittest.TestCase):
    def test_lateral_not_confused_with_ssh_path(self):
        # 关键回归：ls 一个 .ssh 目录，不是横向移动
        self.assertEqual(infer_stage("ls -la /root/.ssh"), "credential_access")
        self.assertEqual(infer_stage("cat ~/.ssh/id_rsa"), "credential_access")
        # 真的 ssh 出去才是横向
        self.assertEqual(infer_stage("ssh -i /root/.ssh/id_rsa deploy@10.0.0.5"), "lateral")
        self.assertEqual(infer_stage("scp /tmp/a root@1.2.3.4:/tmp"), "lateral")

    def test_credential_access(self):
        self.assertEqual(infer_stage("cat /app/.env"), "credential_access")
        self.assertEqual(infer_stage("cat /app/config/database.yml"), "credential_access")

    def test_collection(self):
        self.assertEqual(infer_stage("mysqldump -u root hr employees > /tmp/hr.sql"), "collection")
        self.assertEqual(infer_stage("find / -name '*.sql'"), "collection")

    def test_evasion(self):
        self.assertEqual(infer_stage("history -c"), "evasion")
        self.assertEqual(infer_stage("rm -rf /var/log/*"), "evasion")

    def test_discovery(self):
        self.assertEqual(infer_stage("uname -a"), "discovery")
        self.assertEqual(infer_stage("cat /etc/passwd"), "discovery")
        self.assertEqual(infer_stage("id"), "discovery")

    def test_unknown(self):
        self.assertEqual(infer_stage(""), "unknown")
        self.assertEqual(infer_stage("echo hello"), "unknown")


class TestSeverity(unittest.TestCase):
    def test_login_success_is_high(self):
        self.assertGreaterEqual(severity_for("auth_success", "initial_access"), 80)

    def test_failed_command_capped(self):
        # 命令没执行成功，严重度要被压到 40 以内
        self.assertLessEqual(severity_for("command_failed", "collection"), 40)

    def test_recon_is_low(self):
        self.assertLessEqual(severity_for("session_start", "recon"), 10)


class TestParseTs(unittest.TestCase):
    def test_utc_z(self):
        dt = parse_ts("2026-12-10T13:28:27.320857Z")
        self.assertEqual(dt.year, 2026)
        self.assertEqual(dt.hour, 13)
        self.assertIsNone(dt.tzinfo)  # 存库用 naive UTC

    def test_bad_value_falls_back(self):
        self.assertIsInstance(parse_ts("not-a-date"), datetime)


class TestNormalize(unittest.TestCase):
    LINE = json.dumps({
        "session": "abc123",
        "eventid": "cowrie.command.input",
        "src_ip": "45.147.112.88",
        "input": "cat /app/.env",
        "timestamp": "2026-12-10T13:28:27.320857Z",
        "sensor": "hp-01",
    })

    def test_command_mapping(self):
        ev = normalize(self.LINE)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "command")
        self.assertEqual(ev["stage"], "credential_access")
        self.assertEqual(ev["src_ip"], "45.147.112.88")
        self.assertEqual(ev["session_key"], "abc123")
        self.assertEqual(ev["sensor"], "hp-01")

    def test_dedup_key_is_stable(self):
        a = normalize(self.LINE)
        b = normalize(self.LINE)
        self.assertEqual(a["dedup_key"], b["dedup_key"])
        self.assertEqual(len(a["dedup_key"]), 40)  # sha1 hex

    def test_dedup_key_differs_by_input(self):
        other = self.LINE.replace(".env", "/etc/passwd")
        self.assertNotEqual(normalize(self.LINE)["dedup_key"], normalize(other)["dedup_key"])

    def test_bad_json_returns_none(self):
        self.assertIsNone(normalize("not json"))
        self.assertIsNone(normalize(""))
        self.assertIsNone(normalize('{"no_eventid": 1}'))

    def test_login_failed(self):
        line = json.dumps({
            "session": "s1", "eventid": "cowrie.login.failed",
            "username": "root", "password": "123456",
            "timestamp": "2026-12-10T13:28:27Z", "src_ip": "1.1.1.1",
        })
        ev = normalize(line)
        self.assertEqual(ev["event_type"], "auth_failure")
        self.assertEqual(ev["stage"], "brute_force")
        self.assertEqual(ev["username"], "root")


class TestSummarize(unittest.TestCase):
    def test_stage_path_dedup(self):
        events = [
            {"stage": "recon", "event_type": "session_start", "severity": 10, "src_ip": "1.1.1.1"},
            {"stage": "recon", "event_type": "client_fingerprint", "severity": 15, "src_ip": "1.1.1.1"},
            {"stage": "initial_access", "event_type": "auth_success", "severity": 85, "src_ip": "1.1.1.1"},
            {"stage": "discovery", "event_type": "command", "severity": 45, "src_ip": "1.1.1.1"},
        ]
        s = summarize(events)
        self.assertEqual(s["stage_path"], ["recon", "initial_access", "discovery"])
        self.assertEqual(s["event_count"], 4)
        self.assertEqual(s["max_severity"], 85)
        self.assertTrue(s["has_login_success"])
        self.assertEqual(s["src_ips"], ["1.1.1.1"])


if __name__ == "__main__":
    unittest.main()
