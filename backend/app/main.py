import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import get_settings
from app.core.database import init_db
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
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/v1/health", tags=["Health"])
def health_check():
    from app.services.ml_service import load_model_bundle
    from app.services.shap_service import shap_is_available

    model, _ = load_model_bundle()
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "database_backend": "postgresql" if settings.DATABASE_URL.startswith("postgresql") else "sqlite",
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
