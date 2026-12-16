"""流量导入服务测试。"""
from __future__ import annotations

import json
import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import EventRecord, SessionRecord
from app.services import import_traffic as svc


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


COWRIE_LINE = json.dumps({
    "session": "import-test-01", "protocol": "ssh", "src_ip": "198.51.100.7",
    "src_port": 50000, "dst_ip": "172.20.0.2", "dst_port": 2222,
    "eventid": "cowrie.login.success", "sensor": "test",
    "uuid": "uuid-0001", "timestamp": "2026-12-15T12:30:00.000000Z",
    "message": "login attempt [root/123456] succeeded", "username": "root", "password": "123456",
})

HTTP_LINE = json.dumps({
    "ts": "2026-12-15T12:30:00+00:00", "src_ip": "203.0.113.9", "method": "POST",
    "path": "/api/user", "body": '{"@type":"java.lang.AutoCloseable"}',
    "ua": "Java/1.8", "status": 200,
})


class TestImportTraffic(unittest.TestCase):
    def setUp(self):
        self.db = make_db()

    def tearDown(self):
        self.db.close()

    def test_cowrie_new_session(self):
        r = svc.import_traffic(self.db, COWRIE_LINE, "cowrie", session_name="导入测试")
        self.assertEqual(r["session_name"], "导入测试")
        self.assertEqual(r["stats"]["inserted"], 1)
        self.assertEqual(r["stats"]["bad"], 0)
        self.assertEqual(self.db.query(EventRecord).count(), 1)
        self.assertEqual(self.db.query(SessionRecord).count(), 1)

    def test_httpd_new_session(self):
        r = svc.import_traffic(self.db, HTTP_LINE, "httpd")
        self.assertEqual(r["stats"]["inserted"], 1)
        ev = self.db.query(EventRecord).first()
        self.assertEqual(ev.eventid, "http.fastjson.autotype")

    def test_duplicate_is_skipped(self):
        svc.import_traffic(self.db, COWRIE_LINE, "cowrie")
        r = svc.import_traffic(self.db, COWRIE_LINE, "cowrie")
        self.assertEqual(r["stats"]["inserted"], 0)
        self.assertEqual(r["stats"]["duplicated"], 1)
        self.assertEqual(self.db.query(EventRecord).count(), 1)

    def test_import_into_existing_session(self):
        s = SessionRecord(name="已有", sensor="hp-01")
        self.db.add(s)
        self.db.commit()
        r = svc.import_traffic(self.db, COWRIE_LINE, "cowrie", session_id=s.id)
        self.assertEqual(r["session_id"], s.id)
        self.assertEqual(r["session_name"], "已有")
        self.assertEqual(self.db.query(EventRecord).filter_by(session_id=s.id).count(), 1)

    def test_unknown_session_raises(self):
        with self.assertRaises(ValueError):
            svc.import_traffic(self.db, COWRIE_LINE, "cowrie", session_id=999)

    def test_empty_content_raises(self):
        with self.assertRaises(ValueError):
            svc.import_traffic(self.db, "  \n ", "cowrie")

    def test_bad_source_raises(self):
        with self.assertRaises(ValueError):
            svc.import_traffic(self.db, COWRIE_LINE, "syslog")

    def test_mixed_valid_and_invalid_lines(self):
        content = COWRIE_LINE + "\nnot a json line\n"
        r = svc.import_traffic(self.db, content, "cowrie")
        self.assertEqual(r["stats"]["read"], 2)
        self.assertEqual(r["stats"]["bad"], 1)
        self.assertEqual(r["stats"]["inserted"], 1)


if __name__ == "__main__":
    unittest.main()
