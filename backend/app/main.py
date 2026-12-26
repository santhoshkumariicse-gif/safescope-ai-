import logging
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import func, text
from sqlalchemy.exc import SQLAlchemyError
from app.core.config import get_settings
from app.core.database import SessionLocal, get_db, init_db
from app.core.deps import require_roles
from app.core.logging_config import redact_secrets, setup_logging
from app.core.request_context import get_request_id, set_request_id
from app.models.models import Finding, ScanJob, User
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

logger = logging.getLogger(__name__)

_API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
_MUTATING_METHODS = {"POST", "PUT", "PATCH"}
_ALLOWED_CONTENT_TYPES = ("application/json", "multipart/form-data")


class _BodyTooLargeError(Exception):
    pass


class RequestBodyLimitMiddleware:
    """Pure ASGI middleware enforcing Content-Length and streaming chunked byte limits."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        cfg = get_settings()
        path = (scope.get("path") or "").rstrip("/")
        # Both legacy and per-repository opaque GitHub webhook routes allow MAX_WEBHOOK_BODY_BYTES
        is_webhook = path == "/api/v1/webhooks/github" or path.startswith("/api/v1/webhooks/github/")
        max_bytes = cfg.MAX_WEBHOOK_BODY_BYTES if is_webhook else cfg.MAX_REQUEST_BODY_BYTES
        headers = {k.lower(): v for k, v in (scope.get("headers") or [])}
        method = scope.get("method", "GET")

        raw_req_id = headers.get(b"x-request-id")
        req_id = set_request_id(raw_req_id.decode("latin-1") if raw_req_id else None)
        scope.setdefault("state", {})["request_id"] = req_id

        async def _send_json_err(status_code: int, detail: str, error_code: str):
            import json
            body = json.dumps({"detail": detail, "error_code": error_code, "request_id": req_id}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": status_code,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"x-request-id", req_id.encode("ascii")),
                        (b"x-content-type-options", b"nosniff"),
                        (b"x-frame-options", b"DENY"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})

        cl_raw = headers.get(b"content-length")
        if cl_raw is not None:
            try:
                cl_val = int(cl_raw.decode("ascii").strip())
                if cl_val < 0 or cl_val > max_bytes:
                    await _send_json_err(413, "Request payload exceeds allowed size limit.", "payload_too_large")
                    return
            except ValueError:
                await _send_json_err(400, "Invalid Content-Length header.", "invalid_content_length")
                return

        if method in _MUTATING_METHODS:
            raw_ct = (headers.get(b"content-type") or b"").decode("latin-1").split(";", 1)[0].strip().lower()
            te_chunked = (headers.get(b"transfer-encoding") or b"").decode("latin-1").lower() == "chunked"
            has_body_hint = (cl_raw not in (None, b"", b"0")) or te_chunked
            if has_body_hint and raw_ct and not any(raw_ct == allowed for allowed in _ALLOWED_CONTENT_TYPES):
                await _send_json_err(415, "Unsupported Media Type.", "unsupported_media_type")
                return

            # Pre-read strictly up to max_bytes + 1 so chunked streams abort cleanly with 413
            chunks: list[bytes] = []
            total = 0
            while True:
                msg = await receive()
                if msg["type"] == "http.disconnect":
                    return
                body_part = msg.get("body") or b""
                total += len(body_part)
                if total > max_bytes:
                    await _send_json_err(413, "Request payload exceeds allowed size limit.", "payload_too_large")
                    return
                if body_part:
                    chunks.append(body_part)
                if not msg.get("more_body", False):
                    break

            full_body = b"".join(chunks)
            sent = False

            async def _replay_receive():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": full_body, "more_body": False}
                return {"type": "http.disconnect"}

            await self.app(scope, _replay_receive, send)
            return

        await self.app(scope, receive, send)


def _error_response(status_code: int, detail: str, error_code: str, request: Request | None = None) -> JSONResponse:
    rid = (getattr(request.state, "request_id", None) if request is not None else None) or get_request_id()
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail, "error_code": error_code, "request_id": rid},
        headers={"X-Request-ID": rid},
    )


def create_app() -> FastAPI:
    settings = get_settings()
    setup_logging(settings.LOG_LEVEL, settings.LOG_FORMAT)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        logger.info("Initializing SafeScope AI database schema...")
        init_db()
        try:
            from app.core.rls import system_bypass_session
            from app.services.event_manager import recover_stale_jobs
            with system_bypass_session("startup_stale_job_recovery") as db:
                recovered = recover_stale_jobs(db)
                if recovered:
                    logger.warning("Recovered %d stale running scan job(s) on startup.", recovered)
        except Exception:
            logger.exception("Stale job recovery check failed on startup")
        yield
        logger.info("Shutting down SafeScope AI API.")

    docs_enabled = settings.docs_enabled
    application = FastAPI(
        title="SafeScope AI API",
        description="Real-Time AI-Powered Web Application Security Monitoring Platform",
        version="2.0.0",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Accept", "X-CSRF-Token", "X-Request-ID"],
    )

    @application.middleware("http")
    async def request_guard_and_headers_middleware(request: Request, call_next):
        cfg = get_settings()
        req_id = getattr(request.state, "request_id", None) or set_request_id(request.headers.get("X-Request-ID"))
        set_request_id(req_id)
        response = await call_next(request)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if not (docs_enabled and request.url.path in {"/docs", "/redoc"}):
            response.headers["Content-Security-Policy"] = _API_CSP
        if cfg.APP_ENV.lower() == "production" and cfg.ENABLE_HSTS:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    application.add_middleware(RequestBodyLimitMiddleware)

    @application.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        detail = exc.detail if isinstance(exc.detail, str) else "Request failed."
        resp = _error_response(exc.status_code, redact_secrets(detail), "http_error", request=request)
        if exc.headers:
            for k, v in exc.headers.items():
                resp.headers[k] = v
        return resp

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        sanitized = []
        for err in exc.errors()[:20]:
            loc = ".".join(str(part) for part in err.get("loc", []))
            msg = redact_secrets(str(err.get("msg", "Invalid value.")))
            sanitized.append(f"{loc}: {msg}" if loc else msg)
        return _error_response(422, "; ".join(sanitized) or "Validation failed.", "validation_error", request=request)

    @application.exception_handler(SQLAlchemyError)
    async def sqlalchemy_exception_handler(request: Request, exc: SQLAlchemyError):
        logger.exception("Unhandled database error (%s)", type(exc).__name__)
        return _error_response(500, "A database error occurred.", "database_error", request=request)

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled server exception (%s)", type(exc).__name__)
        return _error_response(500, "Internal server error.", "internal_error", request=request)

    @application.get("/api/v1/health", tags=["Health"])
    def health_check():
        from app.services.ml_service import load_model_bundle
        from app.services.shap_service import shap_is_available

        cfg = get_settings()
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
        if cfg.USE_CELERY_WORKERS or (cfg.RATE_LIMIT_BACKEND or "").lower() == "redis":
            redis_ok = False
            try:
                import redis
                r = redis.from_url(cfg.REDIS_URL, socket_connect_timeout=2, socket_timeout=2)
                redis_ok = bool(r.ping())
            except Exception:
                logger.exception("Health check Redis probe failed")

        model, _ = load_model_bundle()
        healthy = database_ok and (redis_ok is not False)
        return {
            "status": "ok" if healthy else "degraded",
            "app": cfg.APP_NAME,
            "environment": cfg.APP_ENV,
            "database_backend": "postgresql" if cfg.DATABASE_URL.startswith("postgresql") else "sqlite",
            "database_ok": database_ok,
            "redis_ok": redis_ok,
            "celery_enabled": cfg.USE_CELERY_WORKERS,
            "semgrep_enabled": cfg.SEMGREP_ENABLED,
            "zap_enabled": cfg.ZAP_ENABLED,
            "ml_model_loaded": model is not None,
            "shap_available": shap_is_available(),
        }

    @application.get("/api/v1/metrics", tags=["Monitoring"], response_class=PlainTextResponse)
    def prometheus_metrics(
        db=Depends(get_db),
        current_user: User = Depends(require_roles("admin")),
    ):
        """Admin-only, org-scoped Prometheus-compatible operational metrics (zero PII/secrets)."""
        org_id = current_user.organization_id
        findings_by_sev = dict(
            db.query(Finding.severity, func.count(Finding.id))
            .filter(Finding.organization_id == org_id)
            .group_by(Finding.severity)
            .all()
        )
        jobs_by_status = dict(
            db.query(ScanJob.status, func.count(ScanJob.id))
            .filter(ScanJob.organization_id == org_id)
            .group_by(ScanJob.status)
            .all()
        )
        lines = [
            "# HELP safescope_findings_total Stored findings in the caller organization by severity.",
            "# TYPE safescope_findings_total gauge",
        ]
        for sev in ("critical", "high", "medium", "low", "info"):
            lines.append(f'safescope_findings_total{{severity="{sev}"}} {int(findings_by_sev.get(sev, 0))}')
        lines.extend([
            "# HELP safescope_scan_jobs_total Scan jobs in the caller organization by status.",
            "# TYPE safescope_scan_jobs_total gauge",
        ])
        for st in ("queued", "running", "completed", "failed", "cancelled"):
            lines.append(f'safescope_scan_jobs_total{{status="{st}"}} {int(jobs_by_status.get(st, 0))}')
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    prefix = "/api/v1"
    application.include_router(auth.router, prefix=prefix)
    application.include_router(users.router, prefix=prefix)
    application.include_router(repositories.router, prefix=prefix)
    application.include_router(websites.router, prefix=prefix)
    application.include_router(findings.router, prefix=prefix)
    application.include_router(scans.router, prefix=prefix)
    application.include_router(webhooks.router, prefix=prefix)
    application.include_router(analysis.corr_router, prefix=prefix)
    application.include_router(analysis.ml_router, prefix=prefix)
    application.include_router(dashboard_reports.dash_router, prefix=prefix)
    application.include_router(dashboard_reports.report_router, prefix=prefix)
    return application


app = create_app()
