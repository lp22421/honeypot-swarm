"""
DeceptionOps 后端入口

启动：
    .\\run.ps1
    或  docker compose up -d --build

约定：
    成功 -> 直接返回业务对象（HTTP 2xx）
    失败 -> {"error": {"code","message","detail"}, "request_id": "..."}
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from sqlalchemy import select

from .config import settings
from .core.errors import setup_exception_handlers
from .core.middleware import RequestContextMiddleware
from .db import SessionLocal, init_db
from .models import AgentRun, SessionRecord
from .core.deps import require_viewer
from .routers import agent_defs, agent_extensions, agents, analysis_summary, attackers, auth, chat, dispatch, dispositions, events, health, imports, main_sessions, sessions, settings as settings_router, stream, system_settings as system_router


def _setup_logging() -> None:
    logging.basicConfig(
        level=logging.DEBUG if settings.debug else logging.INFO,
        format="%(asctime)s %(levelname)-7s [%(name)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    # 降低第三方库噪声
    for noisy in ("uvicorn.access", "sqlalchemy.engine"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _seed() -> None:
    """首次启动时造一条示例会话 + 内置账号，避免前端看到空白。"""
    with SessionLocal() as db:
        auth.seed_users(db)
        from .services import agent_registry
        agent_registry.seed_builtins(db)

        if db.scalar(select(SessionRecord).limit(1)):
            return
        s = SessionRecord(name="诱捕会话 s-0017", sensor="hp-01", status="running")
        db.add(s)
        db.flush()
        for agent in sessions.AGENTS:
            db.add(AgentRun(session_id=s.id, agent=agent, status="idle", progress=0, summary="待命"))
        db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    _setup_logging()
    logging.getLogger("app").info("starting %s v%s", settings.app_name, settings.version)
    init_db()
    _seed()
    # 启动时应用数据库里保存的 LLM 配置（没有则沿用环境变量）
    with SessionLocal() as _db:
        from .services import llm_settings, system_settings
        llm_settings.apply(llm_settings.load(_db))
        system_settings.apply(_db)
    yield
    logging.getLogger("app").info("shutdown")


app = FastAPI(
    title=settings.app_name,
    version=settings.version,
    description=(
        "多 Agent 协作的欺骗防御系统 · 阶段一\n\n"
        "**响应约定**：成功返回业务对象；失败返回 `{error:{code,message,detail}, request_id}`"
    ),
    lifespan=lifespan,
)

# 中间件顺序：先 CORS 再上下文（保证错误响应也带 CORS 头）
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID", "X-Process-Time-ms"],
)
app.add_middleware(RequestContextMiddleware)


@app.middleware("http")
async def no_store_api(request, call_next):
    """API 响应禁止浏览器缓存，避免实时数据读到旧值。"""
    response = await call_next(request)
    if request.url.path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
    return response


setup_exception_handlers(app)

app.include_router(health.router, prefix="/api")
app.include_router(auth.router, prefix="/api")

# 其余接口一律要求登录（viewer 起步）；写操作在各自 handler 里再收紧角色
_guarded = [Depends(require_viewer)]
app.include_router(sessions.router, prefix="/api", dependencies=_guarded)
app.include_router(events.router, prefix="/api", dependencies=_guarded)
app.include_router(agents.router, prefix="/api", dependencies=_guarded)
app.include_router(dispositions.router, prefix="/api", dependencies=_guarded)
app.include_router(stream.router, prefix="/api", dependencies=_guarded)
app.include_router(attackers.router, prefix="/api", dependencies=_guarded)
app.include_router(analysis_summary.router, prefix="/api", dependencies=_guarded)
app.include_router(settings_router.router, prefix="/api")
app.include_router(agent_defs.router, prefix="/api", dependencies=_guarded)
app.include_router(agent_extensions.router, prefix="/api", dependencies=_guarded)
app.include_router(imports.router, prefix="/api", dependencies=_guarded)
app.include_router(chat.router, prefix="/api", dependencies=_guarded)
app.include_router(dispatch.router, prefix="/api", dependencies=_guarded)
app.include_router(main_sessions.router, prefix="/api", dependencies=_guarded)
app.include_router(system_router.site_router, prefix="/api")
app.include_router(system_router.router, prefix="/api")


# 前端构建产物由后端托管（同源，免跨域）；无 dist 时退化为纯 API
_dist = Path(__file__).resolve().parent.parent / "static"
if _dist.is_dir():
    app.mount("/", StaticFiles(directory=str(_dist), html=True), name="web")


@app.get("/api/info", tags=["meta"], summary="服务信息")
def root():
    return {
        "app": settings.app_name,
        "version": settings.version,
        "docs": "/docs",
        "health": "/api/health",
    }



















