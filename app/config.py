"""
蜜罐多Agent协作平台 后端配置

默认使用 SQLite（零依赖，开箱即用）；配了 DATABASE_URL 就切到 PostgreSQL。
"""
from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "蜜罐多Agent协作平台 API"
    version: str = "0.2.0"
    debug: bool = True

    host: str = "127.0.0.1"
    port: int = 8000

    # 默认 SQLite；PostgreSQL 示例：postgresql+psycopg://user:pass@127.0.0.1:5432/ihfs
    database_url: str = f"sqlite:///{(BASE_DIR / 'data' / 'ihfs.db').as_posix()}"

    # 开发期自动建表（生产应改用 Alembic 迁移）
    auto_create_tables: bool = True

    # 前端联调：本地原型是 file:// 打开，Origin 为 null，故放开
    cors_origins: list[str] = ["*"]

    # 令牌签名密钥：生产必须改，且通过环境变量注入
    secret_key: str = "dev-insecure-secret-change-me"

    # ------------------------ LLM ------------------------
    # provider: fake（默认，无需 Key）| openai（任何 OpenAI 兼容接口）
    llm_provider: str = "fake"
    llm_base_url: str = "https://api.deepseek.com/v1"
    llm_api_key: str = ""
    llm_model_fast: str = "deepseek-chat"
    llm_model_strong: str = "deepseek-chat"
    llm_timeout: float = 30.0
    llm_max_retries: int = 2
    # 单会话 token 预算（估算用，超了只记录不阻断）
    llm_session_budget: int = 60000

    @property
    def llm_enabled(self) -> bool:
        """有 Key 且 provider 不是 fake，才走真实调用。"""
        return self.llm_provider != "fake" and bool(self.llm_api_key)


settings = Settings()

# 确保 SQLite 目录存在
if settings.database_url.startswith("sqlite"):
    (BASE_DIR / "data").mkdir(parents=True, exist_ok=True)


