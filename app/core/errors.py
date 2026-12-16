"""
统一错误模型与异常处理。

约定（定死，后续不改）：
  成功：直接返回业务对象（强类型），HTTP 2xx
  失败：统一返回
        {
          "error": {"code": "...", "message": "...", "detail": ...},
          "request_id": "..."
        }
  这样前端只需判断 res.ok，失败时读 error.code 做分支。
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("app.errors")


def _rid(request: Request) -> str:
    return getattr(request.state, "request_id", "") or request.headers.get("X-Request-ID", "")


def error_body(code: str, message: str, request: Request, detail: Any = None) -> dict:
    return {
        "error": {"code": code, "message": message, "detail": detail},
        "request_id": _rid(request),
    }


class ApiError(Exception):
    """业务异常：抛出后由全局处理器转成标准错误体。"""

    def __init__(self, code: str, message: str, status_code: int = 400, detail: Any = None):
        self.code = code
        self.message = message
        self.status_code = status_code
        self.detail = detail
        super().__init__(message)


# HTTP 状态码 -> 业务错误码
_HTTP_CODE_MAP = {
    400: "BAD_REQUEST",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    409: "CONFLICT",
    422: "VALIDATION_ERROR",
    429: "TOO_MANY_REQUESTS",
    500: "INTERNAL_ERROR",
}


def setup_exception_handlers(app: FastAPI) -> None:
    """注册四类异常处理器：业务异常 / HTTP 异常 / 参数校验 / 未捕获异常。"""

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        logger.warning("ApiError %s %s: %s", exc.code, request.url.path, exc.message)
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(exc.code, exc.message, request, exc.detail),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        code = _HTTP_CODE_MAP.get(exc.status_code, f"HTTP_{exc.status_code}")
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(code, str(exc.detail), request),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        # 只挑出人类看得懂的字段信息，避免把内部结构暴露给前端
        detail = [
            {"field": ".".join(str(x) for x in e.get("loc", [])[1:]), "msg": e.get("msg", "")}
            for e in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content=error_body("VALIDATION_ERROR", "请求参数不合法", request, detail),
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        logger.exception("unhandled error on %s", request.url.path)
        return JSONResponse(
            status_code=500,
            content=error_body("INTERNAL_ERROR", "服务内部错误", request),
        )
