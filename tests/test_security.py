"""认证与授权单元测试（纯标准库，不需要数据库）。"""
from __future__ import annotations

import time
import unittest

from app.core.security import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_VIEWER,
    create_token,
    decode_token,
    has_role,
    hash_password,
    verify_password,
)


class TestPassword(unittest.TestCase):
    def test_hash_then_verify(self):
        h = hash_password("admin123")
        self.assertTrue(verify_password("admin123", h))

    def test_wrong_password_rejected(self):
        h = hash_password("admin123")
        self.assertFalse(verify_password("admin124", h))

    def test_hash_is_salted(self):
        self.assertNotEqual(hash_password("same"), hash_password("same"))

    def test_hash_format(self):
        h = hash_password("x")
        algo, rounds, salt, digest = h.split("$")
        self.assertEqual(algo, "pbkdf2_sha256")
        self.assertEqual(int(rounds), 200_000)
        self.assertTrue(salt)
        self.assertEqual(len(digest), 64)   # sha256 hex

    def test_garbage_hash_rejected(self):
        self.assertFalse(verify_password("x", "not-a-hash"))
        self.assertFalse(verify_password("x", "md5$1$a$b"))


class TestToken(unittest.TestCase):
    def test_roundtrip(self):
        t = create_token("admin", ROLE_ADMIN)
        data = decode_token(t)
        self.assertIsNotNone(data)
        self.assertEqual(data.username, "admin")
        self.assertEqual(data.role, ROLE_ADMIN)

    def test_tampered_payload_rejected(self):
        t = create_token("viewer", ROLE_VIEWER)
        payload, sig = t.split(".")
        # 把角色改成 admin 但签名不变
        forged = payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB") + "." + sig
        self.assertIsNone(decode_token(forged))

    def test_tampered_signature_rejected(self):
        t = create_token("admin", ROLE_ADMIN)
        payload, sig = t.split(".")
        self.assertIsNone(decode_token(f"{payload}.{'0' * len(sig)}"))

    def test_expired_rejected(self):
        t = create_token("admin", ROLE_ADMIN, ttl=-1)
        self.assertIsNone(decode_token(t))

    def test_malformed_rejected(self):
        for bad in ("", "abc", "a.b.c", "only-one-part"):
            self.assertIsNone(decode_token(bad))

    def test_token_changes_each_time(self):
        # 相同用户不同 jti，令牌不应相同
        a = create_token("admin", ROLE_ADMIN)
        time.sleep(0.01)
        b = create_token("admin", ROLE_ADMIN)
        self.assertNotEqual(a, b)


class TestRoles(unittest.TestCase):
    def test_admin_satisfies_all(self):
        self.assertTrue(has_role(ROLE_ADMIN, ROLE_ADMIN))
        self.assertTrue(has_role(ROLE_ADMIN, ROLE_ANALYST))
        self.assertTrue(has_role(ROLE_ADMIN, ROLE_VIEWER))

    def test_analyst_cannot_be_admin(self):
        self.assertFalse(has_role(ROLE_ANALYST, ROLE_ADMIN))
        self.assertTrue(has_role(ROLE_ANALYST, ROLE_ANALYST))
        self.assertTrue(has_role(ROLE_ANALYST, ROLE_VIEWER))

    def test_viewer_limited(self):
        self.assertFalse(has_role(ROLE_VIEWER, ROLE_ADMIN))
        self.assertFalse(has_role(ROLE_VIEWER, ROLE_ANALYST))
        self.assertTrue(has_role(ROLE_VIEWER, ROLE_VIEWER))

    def test_unknown_role_denied(self):
        self.assertFalse(has_role("hacker", ROLE_VIEWER))


if __name__ == "__main__":
    unittest.main()
