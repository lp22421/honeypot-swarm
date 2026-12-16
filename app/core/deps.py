"""认证依赖：从请求里取出当前用户，并做角色校验。"""
from __future__ import annotations

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..core.errors import ApiError
from ..core.security import ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER, TokenData, decode_token, has_role
from ..db import get_db
from ..models import User


def _extract_token(request: Request) -> str:
    """优先 Authorization 头；SSE 无法设头，允许 ?token=。"""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.query_params.get("token", "")


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = _extract_token(request)
    if not token:
        raise ApiError("UNAUTHORIZED", "请先登录", status_code=401)

    data: TokenData | None = decode_token(token)
    if data is None:
        raise ApiError("TOKEN_INVALID", "登录已过期，请重新登录", status_code=401)

    user = db.scalar(select(User).where(User.username == data.username))
    if user is None or not user.is_active:
        raise ApiError("USER_INACTIVE", "账号不存在或已停用", status_code=401)
    return user


def require_role(required: str):
    """生成一个依赖：要求至少某角色。"""

    def _dep(user: User = Depends(get_current_user)) -> User:
        if not has_role(user.role, required):
            raise ApiError(
                "FORBIDDEN",
                f"需要「{required}」及以上权限，当前为「{user.role}」",
                status_code=403,
            )
        return user

    return _dep


require_viewer = require_role(ROLE_VIEWER)
require_analyst = require_role(ROLE_ANALYST)
require_admin = require_role(ROLE_ADMIN)
