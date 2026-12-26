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
    LOG_FORMAT: str = "json"  # json | text
    ENABLE_API_DOCS: bool | None = None  # Defaults: True in dev/test, False in production
    ENABLE_HSTS: bool = False  # Enable ONLY behind HTTPS TLS in production
    MAX_REQUEST_BODY_BYTES: int = 2 * 1024 * 1024  # 2 MiB
    MAX_WEBHOOK_BODY_BYTES: int = 5 * 1024 * 1024  # 5 MiB
    TRUSTED_PROXIES: str = "127.0.0.1,::1"

    # Security — override in .env for any non-dev deployment
    SECRET_KEY: str = "dev-only-change-me-safescope-local-secret-key-2026"
    MFA_ENCRYPTION_KEY: str = "dev-only-change-me-safescope-mfa-encryption-key-2026"
    MFA_PREVIOUS_ENCRYPTION_KEYS: str = ""  # comma-separated retired keys for seamless rotation
    WEBHOOK_ENCRYPTION_KEY: str = "dev-only-change-me-safescope-webhook-encryption-key-2026"
    WEBHOOK_PREVIOUS_ENCRYPTION_KEYS: str = ""
    OWNERSHIP_CHALLENGE_TTL_MINUTES: int = 30
    OWNERSHIP_VERIFY_TIMEOUT_SECONDS: float = 5.0
    OWNERSHIP_VERIFY_MAX_BYTES: int = 4096
    OWNERSHIP_VERIFY_MAX_REDIRECTS: int = 3
    OWNERSHIP_RATE_LIMIT_PER_MINUTE: int = 10
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: str = "lax"
    REFRESH_COOKIE_NAME: str = "safescope_refresh"
    CSRF_COOKIE_NAME: str = "safescope_csrf"
    LOGIN_MAX_FAILED_ATTEMPTS: int = 5
    LOGIN_LOCKOUT_MINUTES: int = 15
    MFA_MAX_FAILED_ATTEMPTS: int = 5
    TOTP_ISSUER: str = "SafeScope AI"
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_BACKEND: str = "auto"  # auto | redis | memory
    RATE_LIMIT_FAIL_CLOSED_AUTH: bool = True
    AUTH_RATE_LIMIT_PER_MINUTE: int = 30
    SCAN_RATE_LIMIT_PER_MINUTE: int = 20
    WEBHOOK_RATE_LIMIT_PER_MINUTE: int = 60
    REPORT_RATE_LIMIT_PER_MINUTE: int = 10
    ML_RATE_LIMIT_PER_MINUTE: int = 15
    MAX_CONCURRENT_SCANS_PER_TARGET: int = 2
    STALE_SCAN_MINUTES: int = 30
    GIT_AUTO_CLONE_ENABLED: bool = False

    # Database — PostgreSQL for Docker/production, SQLite supported for local dev
    DATABASE_URL: str = "sqlite:///./data/safescope.db"
    AUTO_INIT_DB: bool = True
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 10
    DB_POOL_TIMEOUT: int = 30
    DB_POOL_RECYCLE: int = 1800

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

    @property
    def mfa_previous_keys_list(self) -> List[str]:
        return [k.strip() for k in self.MFA_PREVIOUS_ENCRYPTION_KEYS.split(",") if k.strip()]

    @property
    def trusted_proxy_set(self) -> set[str]:
        return {p.strip() for p in self.TRUSTED_PROXIES.split(",") if p.strip()}

    @property
    def docs_enabled(self) -> bool:
        if self.APP_ENV.lower() == "production":
            return bool(self.ENABLE_API_DOCS is True)
        if self.ENABLE_API_DOCS is not None:
            return bool(self.ENABLE_API_DOCS)
        return self.APP_ENV.lower() in {"development", "dev", "local", "test"}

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
            if self.MFA_ENCRYPTION_KEY.startswith("dev-only-") or len(self.MFA_ENCRYPTION_KEY) < 24:
                raise RuntimeError("MFA_ENCRYPTION_KEY must be set to a strong random value when APP_ENV=production.")
            if self.MFA_ENCRYPTION_KEY == self.SECRET_KEY:
                raise RuntimeError("MFA_ENCRYPTION_KEY must be distinct from SECRET_KEY when APP_ENV=production.")
            if self.WEBHOOK_ENCRYPTION_KEY.startswith("dev-only-") or len(self.WEBHOOK_ENCRYPTION_KEY) < 24:
                raise RuntimeError("WEBHOOK_ENCRYPTION_KEY must be set to a strong random value when APP_ENV=production.")
            if self.WEBHOOK_ENCRYPTION_KEY in {self.SECRET_KEY, self.MFA_ENCRYPTION_KEY}:
                raise RuntimeError("WEBHOOK_ENCRYPTION_KEY must be distinct from SECRET_KEY and MFA_ENCRYPTION_KEY when APP_ENV=production.")
            if self.GITHUB_WEBHOOK_SECRET.startswith("dev-webhook-"):
                raise RuntimeError("GITHUB_WEBHOOK_SECRET must be overridden when APP_ENV=production.")
            if not self.COOKIE_SECURE:
                raise RuntimeError("COOKIE_SECURE must be true when APP_ENV=production.")


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.ensure_dirs()
    s.validate_production_secrets()
    return s
