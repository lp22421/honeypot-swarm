"""处置服务单元测试（内存 SQLite，不依赖容器）。"""
from __future__ import annotations

import json
import unittest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import AgentRun, AuditLog, Disposition, SessionRecord
from app.services import disposition as svc

INTEL_REPORT = {
    "risk_level": "high",
    "iocs": [{"type": "ip", "value": "45.147.112.88", "note": "来源 IP"}],
    "actions": [
        {"priority": 1, "action": "封禁来源 IP，并禁用 root 远程登录 / 启用 MFA",
         "reason": "存在暴力破解与成功登录"},
        {"priority": 1, "action": "轮换蜜罐中暴露的凭据", "reason": "读取了凭据文件"},
        {"priority": 3, "action": "人工复核结论后再执行处置", "reason": "校验未通过"},
    ],
}


class TestDisposition(unittest.TestCase):
    def setUp(self):
        engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
        Base.metadata.create_all(engine)
        self.db = sessionmaker(bind=engine)()
        self.db.add(SessionRecord(id=1, name="t", sensor="hp-01"))
        self.db.add(AgentRun(session_id=1, agent="intel", status="done",
                             result=json.dumps(INTEL_REPORT)))
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_generate_maps_action_types(self):
        items = svc.generate(self.db, 1)
        types = [d.action_type for d in items]
        self.assertIn("block_ip", types)
        self.assertIn("rotate_credential", types)
        self.assertIn("manual_review", types)

    def test_block_ip_gets_target_from_iocs(self):
        items = svc.generate(self.db, 1)
        block = next(d for d in items if d.action_type == "block_ip")
        self.assertEqual(block.target, "45.147.112.88")

    def test_generate_writes_audit(self):
        svc.generate(self.db, 1)
        logs = self.db.scalars(select(AuditLog)).all()
        self.assertTrue(any(a.action == "create_disposition" for a in logs))

    def test_approve_executes_and_audits(self):
        items = svc.generate(self.db, 1)
        d = next(x for x in items if x.action_type == "block_ip")
        out = svc.approve(self.db, d.id, actor="张工")
        self.assertEqual(out.status, "executed")
        self.assertIn("模拟执行", out.result)

        logs = self.db.scalars(select(AuditLog).where(AuditLog.disposition_id == d.id)).all()
        actions = [a.action for a in logs]
        self.assertIn("approve", actions)
        self.assertIn("execute", actions)

    def test_reject_marks_status(self):
        items = svc.generate(self.db, 1)
        d = items[0]
        out = svc.reject(self.db, d.id, actor="李工", reason="影响面不清")
        self.assertEqual(out.status, "rejected")
        self.assertEqual(out.result, "影响面不清")

    def test_cannot_approve_twice(self):
        items = svc.generate(self.db, 1)
        d = next(x for x in items if x.action_type == "block_ip")
        svc.approve(self.db, d.id)
        with self.assertRaises(ValueError):
            svc.approve(self.db, d.id)

    def test_manual_review_not_executable(self):
        items = svc.generate(self.db, 1)
        d = next(x for x in items if x.action_type == "manual_review")
        self.assertEqual(d.executable, 0)
        out = svc.approve(self.db, d.id)
        self.assertEqual(out.status, "failed")
        self.assertIn("人工处理", out.result)

    def test_regenerate_keeps_history(self):
        items = svc.generate(self.db, 1)
        done = next(x for x in items if x.action_type == "block_ip")
        svc.approve(self.db, done.id)

        svc.generate(self.db, 1)  # 重新生成

        allrows = self.db.scalars(select(Disposition)).all()
        executed = [d for d in allrows if d.status == "executed"]
        pending = [d for d in allrows if d.status == "pending"]
        self.assertEqual(len(executed), 1)      # 历史保留
        self.assertEqual(len(pending), 3)       # 新一轮全部重新生成

    def test_no_report_raises(self):
        self.db.query(AgentRun).delete()
        self.db.commit()
        with self.assertRaises(ValueError):
            svc.generate(self.db, 1)


if __name__ == "__main__":
    unittest.main()
