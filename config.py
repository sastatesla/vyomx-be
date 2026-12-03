import os
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings and configuration."""
    model_config = SettingsConfigDict(
        env_prefix="PENTEST_",
        env_file=".env",
        extra="ignore"
    )

    # Application
    APP_NAME: str = "Agentic Penetration Testing Platform"
    DEBUG: bool = False
    DATA_DIR: Path = Path("./data")
    ALLOWED_ORIGINS: str = "http://localhost:5173,http://localhost:8000"

    # Database & Distributed Broker
    DATABASE_URL: str = "sqlite+aiosqlite:///./data/pentest.db"
    CHECKPOINTS_DB_URL: str = "sqlite:///./data/checkpoints.db"
    REDIS_URL: str | None = None

    # Testing & Rate Limits
    DEFAULT_MAX_REQUESTS: int = 1000
    DEFAULT_MAX_DURATION_SECONDS: int = 3600
    DEFAULT_RATE_LIMIT_RPS: int = 10
    DEFAULT_MAX_CRAWL_DEPTH: int = 3
    DEFAULT_MAX_CRAWL_PAGES: int = 100

    # Google Cloud & Vertex AI configuration
    GOOGLE_PROJECT_ID: str = os.getenv("GOOGLE_CLOUD_PROJECT_ID", "")
    GOOGLE_LOCATION: str = os.getenv("PENTEST_GOOGLE_LOCATION", "us-central1")
    GEMINI_PLANNER_MODEL: str = "gemini-2.5-flash"
    GEMINI_REASONING_MODEL: str = "gemini-2.5-flash"
    GOOGLE_CREDENTIALS_PATH: str | None = os.getenv("GOOGLE_APPLICATION_CREDENTIALS")

    # Redaction
    REDACT_KEYS: list[str] = [
        "authorization", "token", "access_token", "refresh_token",
        "api_key", "apikey", "password", "secret", "cookie", "set-cookie",
        "session", "jwt", "bearer"
    ]


settings = Settings()
settings.DATA_DIR.mkdir(parents=True, exist_ok=True)

# Ensure standard Google Cloud environment variables are populated if configured
if settings.GOOGLE_PROJECT_ID:
    os.environ.setdefault("GOOGLE_CLOUD_PROJECT", settings.GOOGLE_PROJECT_ID)
    os.environ.setdefault("GCLOUD_PROJECT", settings.GOOGLE_PROJECT_ID)

