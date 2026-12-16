"""
请求上下文中间件：为每个请求生成 request_id，记录耗时与访问日志。

request_id 优先取客户端传来的 X-Request-ID（便于前后端联调时串联），
否则本地生成。响应头会回传，日志里也会带上。
"""
from __future__ import annotations

import logging
import time
import uuid

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

logger = logging.getLogger("app.access")


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        rid = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
        request.state.request_id = rid
        started = time.perf_counter()

        try:
            response = await call_next(request)
        except Exception:
            # 交给全局异常处理器，但要先记一笔，方便定位
            cost = (time.perf_counter() - started) * 1000
            logger.exception("rid=%s %s %s -> EXCEPTION %.1fms",
                             rid, request.method, request.url.path, cost)
            raise
        finally:
            pass

        cost = (time.perf_counter() - started) * 1000
        response.headers["X-Request-ID"] = rid
        response.headers["X-Process-Time-ms"] = f"{cost:.1f}"

        # 静态资源与健康检查不刷屏
        if not request.url.path.startswith(("/docs", "/openapi", "/redoc")):
            logger.info(
                "rid=%s %s %s -> %s %.1fms",
                rid, request.method, request.url.path, response.status_code, cost,
            )
        return response
