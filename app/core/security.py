"""
认证与授权（仅用标准库，不引入额外依赖）

- 口令：PBKDF2-HMAC-SHA256 + 随机盐，20 万轮
- 令牌：HMAC-SHA256 签名的无状态 token（payload.signature），带过期时间
- 角色：admin / analyst / viewer
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from ..config import settings

PBKDF2_ROUNDS = 200_000
TOKEN_TTL = 12 * 3600          # 12 小时

ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_VIEWER = "viewer"

# 角色能力：数字越大权限越高
ROLE_RANK = {ROLE_VIEWER: 1, ROLE_ANALYST: 2, ROLE_ADMIN: 3}


# ----------------------------- 口令 -----------------------------
def hash_password(password: str, salt: str | None = None) -> str:
    """返回 pbkdf2_sha256$轮数$盐$摘要。"""
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ROUNDS
    )
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt, expect = stored.split("$")
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), int(rounds)
    )
    return hmac.compare_digest(digest.hex(), expect)


# ----------------------------- 令牌 -----------------------------
def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _sign(payload_b64: str) -> str:
    mac = hmac.new(settings.secret_key.encode(), payload_b64.encode(), hashlib.sha256)
    return _b64(mac.digest())


def _default_ttl() -> int:
    try:
        from ..services import system_settings
        return int(system_settings.get("token_ttl_hours")) * 3600
    except Exception:  # noqa: BLE001
        return TOKEN_TTL


def create_token(username: str, role: str, ttl: int | None = None) -> str:
    if ttl is None:
        ttl = _default_ttl()
    payload = {
        "u": username,
        "r": role,
        "exp": int(time.time()) + ttl,
        "jti": secrets.token_hex(8),
    }
    payload_b64 = _b64(json.dumps(payload, separators=(",", ":")).encode())
    return f"{payload_b64}.{_sign(payload_b64)}"


@dataclass
class TokenData:
    username: str
    role: str
    exp: int


def decode_token(token: str) -> TokenData | None:
    """校验签名与过期时间；失败返回 None。"""
    try:
        payload_b64, sig = token.split(".")
    except ValueError:
        return None

    if not hmac.compare_digest(_sign(payload_b64), sig):
        return None

    try:
        payload = json.loads(_unb64(payload_b64))
    except (json.JSONDecodeError, ValueError):
        return None

    if int(payload.get("exp", 0)) < int(time.time()):
        return None

    return TokenData(
        username=str(payload.get("u", "")),
        role=str(payload.get("r", ROLE_VIEWER)),
        exp=int(payload.get("exp", 0)),
    )


def has_role(role: str, required: str) -> bool:
    """角色是否满足最低要求。"""
    return ROLE_RANK.get(role, 0) >= ROLE_RANK.get(required, 99)
