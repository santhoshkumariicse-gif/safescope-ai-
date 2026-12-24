import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from app.core.config import get_settings
from app.core.database import SessionLocal, init_db
from app.core.logging_config import setup_logging
from app.api import (
    analysis,
    auth,
    dashboard_reports,
    findings,
    repositories,
    scans,
    users,
    webhooks,
    websites,
)

settings = get_settings()
setup_logging(settings.LOG_LEVEL)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    logger.info("Initializing SafeScope AI database schema...")
    init_db()
    try:
        from app.services.event_manager import recover_stale_jobs
        db = SessionLocal()
        try:
            recovered = recover_stale_jobs(db)
            if recovered:
                logger.warning("Recovered %d stale running scan job(s) on startup.", recovered)
        finally:
            db.close()
    except Exception:
        logger.exception("Stale job recovery check failed on startup")
    yield
    logger.info("Shutting down SafeScope AI API.")


app = FastAPI(
    title="SafeScope AI API",
    description="Real-Time AI-Powered Web Application Security Monitoring Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


@app.get("/api/v1/health", tags=["Health"])
def health_check():
    from app.services.ml_service import load_model_bundle
    from app.services.shap_service import shap_is_available

    database_ok = False
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
            database_ok = True
        finally:
            db.close()
    except Exception:
        logger.exception("Health check database probe failed")

    redis_ok: bool | None = None
    if settings.USE_CELERY_WORKERS:
        redis_ok = False
        try:
            import redis
            r = redis.from_url(settings.REDIS_URL, socket_connect_timeout=2, socket_timeout=2)
            redis_ok = bool(r.ping())
        except Exception:
            logger.exception("Health check Redis probe failed")

    model, _ = load_model_bundle()
    healthy = database_ok and (redis_ok is not False)
    return {
        "status": "ok" if healthy else "degraded",
        "app": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "database_backend": "postgresql" if settings.DATABASE_URL.startswith("postgresql") else "sqlite",
        "database_ok": database_ok,
        "redis_ok": redis_ok,
        "celery_enabled": settings.USE_CELERY_WORKERS,
        "semgrep_enabled": settings.SEMGREP_ENABLED,
        "zap_enabled": settings.ZAP_ENABLED,
        "ml_model_loaded": model is not None,
        "shap_available": shap_is_available(),
    }


PREFIX = "/api/v1"
app.include_router(auth.router, prefix=PREFIX)
app.include_router(users.router, prefix=PREFIX)
app.include_router(repositories.router, prefix=PREFIX)
app.include_router(websites.router, prefix=PREFIX)
app.include_router(findings.router, prefix=PREFIX)
app.include_router(scans.router, prefix=PREFIX)
app.include_router(webhooks.router, prefix=PREFIX)
app.include_router(analysis.corr_router, prefix=PREFIX)
app.include_router(analysis.ml_router, prefix=PREFIX)
app.include_router(dashboard_reports.dash_router, prefix=PREFIX)
app.include_router(dashboard_reports.report_router, prefix=PREFIX)
