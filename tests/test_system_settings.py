"""系统配置（通用配置）测试：读写、清理、Webhook、令牌 TTL、修改密码。"""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.errors import ApiError
from app.core.security import create_token, decode_token, hash_password, verify_password
from app.db import Base
from app.models import EventRecord, SessionRecord, User
from app.routers import auth
from app.services import system_settings as svc


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


class TestSystemSettings(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        svc.apply(self.db)

    def tearDown(self):
        svc.apply(self.db)
        self.db.close()

    def test_defaults(self):
        s = svc.load(self.db)
        self.assertEqual(s["site_name"], "蜜罐多Agent协作平台")
        self.assertEqual(s["token_ttl_hours"], 12)
        self.assertEqual(s["data_retention_days"], 0)

    def test_save_and_reload(self):
        cfg = svc.save(self.db, {"site_name": "  我的平台  ", "token_ttl_hours": 6,
                                 "password_min_length": 10})
        self.assertEqual(cfg["site_name"], "我的平台")
        self.assertEqual(cfg["token_ttl_hours"], 6)
        again = svc.load(self.db)
        self.assertEqual(again["password_min_length"], 10)
        self.assertEqual(svc.current()["token_ttl_hours"], 6)

    def test_bounds_are_clamped(self):
        cfg = svc.save(self.db, {"token_ttl_hours": 99999, "password_min_length": 1,
                                 "login_max_failures": 0})
        self.assertEqual(cfg["token_ttl_hours"], 720)
        self.assertEqual(cfg["password_min_length"], 6)
        self.assertEqual(cfg["login_max_failures"], 3)

    def test_cleanup_old_events(self):
        s = SessionRecord(name="t", sensor="hp-01")
        self.db.add(s)
        self.db.commit()
        old = datetime.now(timezone.utc) - timedelta(days=30)
        self.db.add_all([
            EventRecord(session_id=s.id, eventid="x", dedup_key="old", ts=old),
            EventRecord(session_id=s.id, eventid="x", dedup_key="new",
                        ts=datetime.now(timezone.utc)),
        ])
        self.db.commit()
        svc.save(self.db, {"data_retention_days": 7})
        deleted = svc.cleanup_old_events(self.db)
        self.assertEqual(deleted, 1)
        self.assertEqual(self.db.query(EventRecord).count(), 1)

    def test_cleanup_disabled_raises(self):
        with self.assertRaises(ValueError):
            svc.cleanup_old_events(self.db)

    def test_webhook_scheme(self):
        with self.assertRaises(ValueError):
            svc.send_webhook("ftp://example.com", {"text": "x"})

    def test_runtime_switches_saved(self):
        cfg = svc.save(self.db, {"traffic_capture": False, "experimental_auto_deps": False,
                                 "web_search_enabled": True, "web_search_provider": "brave",
                                 "http_proxy": "  http://127.0.0.1:7890  "})
        self.assertFalse(cfg["traffic_capture"])
        self.assertFalse(cfg["experimental_auto_deps"])
        self.assertTrue(cfg["web_search_enabled"])
        self.assertEqual(cfg["web_search_provider"], "brave")
        self.assertEqual(cfg["http_proxy"], "http://127.0.0.1:7890")

    def test_constraint_injection_switches(self):
        from app.agents.orchestrator import _inject_enabled
        svc.save(self.db, {"constraint_inject_builtin": False})
        self.assertFalse(_inject_enabled("observer"))
        self.assertTrue(_inject_enabled("my_custom_agent"))
        svc.save(self.db, {"constraint_inject_custom": False})
        self.assertFalse(_inject_enabled("my_custom_agent"))

    def test_token_ttl_follows_setting(self):
        svc.save(self.db, {"token_ttl_hours": 1})
        token = create_token("admin", "admin")
        data = decode_token(token)
        self.assertIsNotNone(data)
        remaining = data.exp - int(datetime.now(timezone.utc).timestamp())
        self.assertTrue(3500 <= remaining <= 3605, remaining)


class TestChangePassword(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        svc.apply(self.db)
        self.user = User(username="u1", password_hash=hash_password("oldpass123"),
                         role="viewer", display_name="U1")
        self.db.add(self.user)
        self.db.commit()

    def tearDown(self):
        svc.apply(self.db)
        self.db.close()

    def test_short_new_password_rejected(self):
        svc.save(self.db, {"password_min_length": 10})
        with self.assertRaises(ApiError):
            auth.change_password(
                auth.ChangePasswordRequest(old_password="oldpass123", new_password="short"),
                self.db, self.user)

    def test_wrong_old_password_rejected(self):
        with self.assertRaises(ApiError):
            auth.change_password(
                auth.ChangePasswordRequest(old_password="nope", new_password="newpass123"),
                self.db, self.user)

    def test_change_success(self):
        res = auth.change_password(
            auth.ChangePasswordRequest(old_password="oldpass123", new_password="newpass456"),
            self.db, self.user)
        self.assertEqual(res, {"ok": True})
        self.assertTrue(verify_password("newpass456", self.user.password_hash))


if __name__ == "__main__":
    unittest.main()
