"""异常日志分析页的全流量分析汇总测试。"""
from __future__ import annotations

import json
import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import (EventRecord, MainSession, MainTask, MainTaskRun, SessionRecord)
from app.services import agent_registry as reg
from app.services import analysis_summary as svc


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


class TestAnalysisSummary(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        reg.seed_builtins(self.db)
        self.db.add(SessionRecord(id=1, name="诱捕会话", sensor="hp-01"))
        ev = EventRecord(session_id=1, src_ip="203.0.113.50", stage="discovery",
                         eventid="cowrie.command.input", event_type="command",
                         severity=45, command="whoami", ts=None,
                         dedup_key="k1", session_key="s1")
        self.db.add(ev)
        self.db.flush()
        self.ev_id = ev.id

        self.db.add(MainSession(
            id=1, title="全流量 · 203.0.113.50",
            target=json.dumps({"mode": "traffic", "selection": {
                "label": "全部会话 · IP 203.0.113.50", "count": 1,
            }}, ensure_ascii=False),
        ))
        self.db.add(MainSession(
            id=2, title="旧版会话",
            target=json.dumps({"mode": "traffic", "selection": {
                "label": "旧会话 · 旧版范围", "count": 1,
            }}, ensure_ascii=False),
        ))
        self.db.add(MainTask(
            id=1, main_session_id=1, command="分析这个攻击者", status="done",
            config=json.dumps({
                "agents": ["observer", "profiler", "designer"],
                "target": {"mode": "traffic", "session_id": 1,
                           "src_ips": ["203.0.113.50"], "event_ids": [ev.id]},
            }, ensure_ascii=False),
        ))
        self.db.add_all([
            MainTaskRun(task_id=1, agent="observer", status="done",
                        summary="侦察",
                        result=json.dumps({"narrative": "信息搜集完成"}, ensure_ascii=False)),
            MainTaskRun(task_id=1, agent="profiler", status="done",
                        summary="分析完成",
                        result=json.dumps({
                            "narrative": "攻击链：侦察 → 环境发现",
                            "chain_summary": "攻击链：侦察 → 环境发现（共 1 条阶段事件）。",
                            "intent_label": "仅侦察", "risk_level": "medium",
                            "risk_label": "中", "iocs": [{"type": "ip", "value": "203.0.113.50"}],
                            "actions": [{"priority": 1, "action": "封禁来源 IP"}],
                            "verdict": "pass", "issues": [],
                            "attack_method": "SSH 口令爆破并成功登录",
                            "attack_method_principle": "攻击者批量尝试 SSH 弱口令并登录成功。",
                        }, ensure_ascii=False)),
            MainTaskRun(task_id=1, agent="designer", status="done",
                        summary="已绘图",
                        result=json.dumps({
                            "title": "攻击链意图图", "intent_label": "仅侦察",
                            "risk_level": "medium", "risk_label": "中",
                            "source_ip": "203.0.113.50",
                            "nodes": [{"id": "source", "kind": "source", "label": "来源 IP"},
                                      {"id": "intent", "kind": "intent", "label": "最终意图：仅侦察"}],
                            "edges": [{"source": "source", "target": "intent"}],
                            "narrative": "已绘制攻击链意图图",
                        }, ensure_ascii=False)),
        ])
        # attacker 模式的任务不应汇总进来
        self.db.add(MainTask(
            id=2, main_session_id=1, command="攻击记录任务", status="done",
            config=json.dumps({"agents": ["observer"],
                               "target": {"mode": "attacker", "session_id": 1,
                                          "src_ip": "203.0.113.50"}}),
        ))
        self.db.add(MainTaskRun(task_id=2, agent="observer", status="done",
                                result=json.dumps({"narrative": "攻击记录"})))
        # 旧版格式（画像结果没有 chain_summary）的任务也不汇总
        self.db.add(MainTask(
            id=3, main_session_id=2, command="旧版分析", status="done",
            config=json.dumps({"agents": ["profiler"],
                               "target": {"mode": "traffic", "session_id": 1}}),
        ))
        self.db.add(MainTaskRun(task_id=3, agent="profiler", status="done",
                                result=json.dumps({"narrative": "旧版画像",
                                                   "intent_label": "仅侦察"})))
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_records_built_from_traffic_tasks_only(self):
        records = svc.traffic_analysis_records(self.db)
        self.assertEqual(len(records), 2)
        r = next(x for x in records if x["task_id"] == 1)
        self.assertFalse(r["legacy"])
        self.assertEqual(r["main_session_id"], 1)
        self.assertEqual(r["label"], "全部会话 · IP 203.0.113.50")
        self.assertEqual(r["status"], "done")
        self.assertEqual(r["src_ips"], ["203.0.113.50"])
        self.assertEqual(r["session_ids"], [1])
        self.assertEqual(r["events"], 1)
        self.assertEqual([a["agent"] for a in r["agents"]],
                         ["observer", "profiler", "designer"])
        self.assertEqual(r["agents"][1]["name"], "分析总结攻击链 Agent")
        self.assertEqual(r["summary"]["risk_level"], "medium")
        self.assertEqual(r["summary"]["intent_label"], "仅侦察")
        self.assertEqual(r["summary"]["attack_method"], "SSH 口令爆破并成功登录")
        self.assertIn("弱口令", r["summary"]["attack_method_principle"])
        self.assertEqual(r["summary"]["iocs_count"], 1)
        self.assertEqual(r["summary"]["actions_count"], 1)
        self.assertIn("侦察", r["summary"]["chain_summary"])
        self.assertIsNotNone(r["graph"])
        self.assertEqual(len(r["graph"]["nodes"]), 2)
        self.assertEqual(len(r["graph"]["edges"]), 1)
        self.assertIn("<svg", r["graph"]["svg"])
        self.assertEqual(r["history_count"], 1)

    def test_legacy_results_are_kept_and_marked(self):
        records = svc.traffic_analysis_records(self.db)
        legacy = next(r for r in records if r["task_id"] == 3)
        self.assertTrue(legacy["legacy"])
        self.assertIsNone(legacy["graph"])
        self.assertEqual(legacy["agents"][0]["agent"], "profiler")
        self.assertEqual(legacy["agents"][0]["name"], "画像 Agent（旧版）")

    def test_duplicate_same_scope_collapsed(self):
        self.db.add(MainTask(
            id=9, main_session_id=1, command="重复分析", status="done",
            config=json.dumps({"agents": ["observer"], "target": {
                "mode": "traffic", "session_id": 1, "src_ips": ["203.0.113.50"],
                "event_ids": [self.ev_id]}}),
        ))
        self.db.add(MainTaskRun(task_id=9, agent="observer", status="done",
                                result=json.dumps({"narrative": "重复"})))
        self.db.commit()
        records = svc.traffic_analysis_records(self.db)
        same = [r for r in records
                if r["main_session_id"] == 1 and r["label"] == "全部会话 · IP 203.0.113.50"]
        self.assertEqual(len(same), 1)
        self.assertEqual(same[0]["task_id"], 9)
        self.assertEqual(same[0]["history_count"], 2)

    def test_limit(self):
        self.assertEqual(len(svc.traffic_analysis_records(self.db, limit=1)), 1)
        self.assertEqual(len(svc.traffic_analysis_records(self.db, limit=5)), 2)


if __name__ == "__main__":
    unittest.main()
