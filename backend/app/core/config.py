import os
from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_ENV: str = "development"
    APP_NAME: str = "SafeScope AI"
    LOG_LEVEL: str = "INFO"

    # Security — override in .env for any non-dev deployment
    SECRET_KEY: str = "dev-only-change-me-safescope-local-secret-key-2026"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    RATE_LIMIT_ENABLED: bool = True
    AUTH_RATE_LIMIT_PER_MINUTE: int = 30
    SCAN_RATE_LIMIT_PER_MINUTE: int = 20
    MAX_CONCURRENT_SCANS_PER_TARGET: int = 2
    STALE_SCAN_MINUTES: int = 30
    GIT_AUTO_CLONE_ENABLED: bool = False

    # Database — PostgreSQL for Docker/production, SQLite supported for local dev
    DATABASE_URL: str = "sqlite:///./data/safescope.db"

    # CORS (comma-separated origins)
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # GitHub Integration (Phase 5)
    GITHUB_WEBHOOK_SECRET: str = "dev-webhook-secret-change-me"
    GITHUB_TOKEN: str = ""

    # Semgrep SAST (Phase 6)
    SEMGREP_ENABLED: bool = True
    SEMGREP_TIMEOUT_SECONDS: int = 180
    SEMGREP_ALLOWED_BASE_DIR: str = "./workspaces"

    # OWASP ZAP DAST (Phase 7)
    ZAP_ENABLED: bool = False
    ZAP_API_URL: str = "http://localhost:8080"
    ZAP_API_KEY: str = ""
    ZAP_ALLOW_ACTIVE_SCAN: bool = False
    ZAP_ALLOW_LOCAL_TESTING_TARGETS: bool = False
    ZAP_MAX_REQUESTS_PER_SECOND: int = 5

    # Event Manager (Phase 8)
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"
    USE_CELERY_WORKERS: bool = False

    # ML & SHAP (Phases 10-11)
    ML_MODEL_PATH: str = "../ml/artifacts/safescope_rf.joblib"
    ML_METADATA_PATH: str = "../ml/artifacts/safescope_rf_metadata.json"

    # Reports output directory
    REPORTS_DIR: str = "./reports_output"

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    def ensure_dirs(self) -> None:
        if self.DATABASE_URL.startswith("sqlite:///"):
            db_path = self.DATABASE_URL.replace("sqlite:///", "", 1)
            db_dir = os.path.dirname(db_path)
            if db_dir:
                os.makedirs(db_dir, exist_ok=True)
        os.makedirs(self.REPORTS_DIR, exist_ok=True)
        os.makedirs(self.SEMGREP_ALLOWED_BASE_DIR, exist_ok=True)


    def validate_production_secrets(self) -> None:
        if self.APP_ENV.lower() == "production":
            if self.SECRET_KEY.startswith("dev-only-") or len(self.SECRET_KEY) < 24:
                raise RuntimeError("SECRET_KEY must be set to a strong random value when APP_ENV=production.")
            if self.GITHUB_WEBHOOK_SECRET.startswith("dev-webhook-"):
                raise RuntimeError("GITHUB_WEBHOOK_SECRET must be overridden when APP_ENV=production.")


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.ensure_dirs()
    s.validate_production_secrets()
    return s
