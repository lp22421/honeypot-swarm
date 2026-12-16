"""登录与当前用户。"""
from __future__ import annotations

import time

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..core.deps import get_current_user
from ..core.errors import ApiError
from ..core.security import ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER, create_token, hash_password, verify_password
from ..db import get_db
from ..models import User
from ..services import system_settings

router = APIRouter(prefix="/auth", tags=["auth"])

# 首次启动时创建的内置账号（演示用，生产必须改）
SEED_USERS = [
    ("admin", "admin123", ROLE_ADMIN, "管理员"),
    ("analyst", "analyst123", ROLE_ANALYST, "分析师"),
    ("viewer", "viewer123", ROLE_VIEWER, "观察员"),
]


class LoginRequest(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    username: str
    role: str
    display_name: str


def seed_users(db: Session) -> None:
    if db.scalar(select(User).limit(1)) is not None:
        return
    for username, password, role, name in SEED_USERS:
        db.add(User(username=username, password_hash=hash_password(password),
                    role=role, display_name=name))
    db.commit()


_failures: dict[str, list[float]] = {}


def _locked_seconds(username: str, now: float) -> int:
    limit = int(system_settings.get("login_max_failures"))
    window = int(system_settings.get("login_lock_minutes")) * 60
    fails = [t for t in _failures.get(username, []) if now - t < window]
    _failures[username] = fails
    if len(fails) >= limit:
        return max(1, int(window - (now - fails[-1])))
    return 0


@router.post("/login", summary="登录，返回令牌")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    now = time.time()
    wait = _locked_seconds(payload.username, now)
    if wait > 0:
        raise ApiError("LOGIN_LOCKED", f"登录失败次数过多，请 {wait} 秒后再试", status_code=429)

    user = db.scalar(select(User).where(User.username == payload.username))
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        _failures.setdefault(payload.username, []).append(now)
        raise ApiError("LOGIN_FAILED", "用户名或密码错误", status_code=401)

    _failures.pop(payload.username, None)
    token = create_token(user.username, user.role)
    return {
        "token": token,
        "user": {"username": user.username, "role": user.role, "display_name": user.display_name},
    }


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str


@router.post("/change-password", summary="修改当前账号密码")
def change_password(payload: ChangePasswordRequest, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    if not verify_password(payload.old_password, user.password_hash):
        raise ApiError("WRONG_PASSWORD", "原密码不正确", status_code=400)
    min_len = int(system_settings.get("password_min_length"))
    if len(payload.new_password) < min_len:
        raise ApiError("PASSWORD_TOO_SHORT", f"新密码至少 {min_len} 位", status_code=400)
    if payload.new_password == payload.old_password:
        raise ApiError("PASSWORD_UNCHANGED", "新密码不能与原密码相同", status_code=400)
    user.password_hash = hash_password(payload.new_password)
    db.commit()
    return {"ok": True}


@router.get("/me", summary="当前登录用户")
def me(user: User = Depends(get_current_user)):
    return {"username": user.username, "role": user.role, "display_name": user.display_name}


@router.post("/logout", summary="退出（客户端丢弃令牌即可）")
def logout(user: User = Depends(get_current_user)):
    return {"ok": True, "username": user.username}

