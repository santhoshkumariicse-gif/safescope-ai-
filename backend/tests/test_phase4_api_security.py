import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import get_settings  # noqa: E402
from app.core.logging_config import redact_secrets  # noqa: E402
from app.core.rate_limit import enforce_rate_limit, rate_limiter, reset_redis_client  # noqa: E402
from app.core.request_context import get_request_id, validate_or_create_request_id  # noqa: E402
from app.main import create_app  # noqa: E402


def _make_app_client(monkeypatch, env_overrides: dict) -> TestClient:
    for k, v in env_overrides.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    return TestClient(create_app(), raise_server_exceptions=False)


def test_phase4a_docs_enabled_in_dev_and_disabled_in_prod(monkeypatch):
    # Development: docs enabled
    c_dev = _make_app_client(
        monkeypatch,
        {
            "APP_ENV": "development",
            "ENABLE_API_DOCS": "true",
            "RATE_LIMIT_ENABLED": "false",
            "USE_CELERY_WORKERS": "false",
        },
    )
    assert c_dev.get("/docs").status_code == 200
    assert c_dev.get("/redoc").status_code == 200
    assert c_dev.get("/openapi.json").status_code == 200

    # Production: docs, redoc, openapi disabled by default (404)
    c_prod = _make_app_client(
        monkeypatch,
        {
            "APP_ENV": "production",
            "SECRET_KEY": "p" * 40,
            "MFA_ENCRYPTION_KEY": "m" * 40,
            "GITHUB_WEBHOOK_SECRET": "w" * 40,
            "COOKIE_SECURE": "true",
            "ENABLE_HSTS": "true",
            "RATE_LIMIT_ENABLED": "false",
            "USE_CELERY_WORKERS": "false",
        },
    )
    c_prod.cookies.clear()
    monkeypatch.delenv("ENABLE_API_DOCS", raising=False)
    get_settings.cache_clear()
    c_prod = TestClient(create_app(), raise_server_exceptions=False)
    assert c_prod.get("/docs").status_code == 404
    assert c_prod.get("/redoc").status_code == 404
    assert c_prod.get("/openapi.json").status_code == 404

    # HSTS present ONLY when APP_ENV=production & ENABLE_HSTS=true
    r_h = c_prod.get("/api/v1/health")
    assert r_h.headers.get("strict-transport-security") == "max-age=31536000; includeSubDomains"
    assert "default-src 'none'" in r_h.headers.get("content-security-policy", "")
    get_settings.cache_clear()


def test_phase4b_request_size_content_type_and_webhook_limits(monkeypatch):
    c = _make_app_client(
        monkeypatch,
        {
            "APP_ENV": "development",
            "MAX_REQUEST_BODY_BYTES": "256",
            "MAX_WEBHOOK_BODY_BYTES": "512",
            "RATE_LIMIT_ENABLED": "false",
            "USE_CELERY_WORKERS": "false",
        },
    )
    # Below limit
    r_ok = c.post("/api/v1/auth/login", content=json.dumps({"email": "a@example.com", "password": "x" * 10}), headers={"Content-Type": "application/json"})
    assert r_ok.status_code != 413

    # Exact limit (256 bytes) passes size check
    pad_len = 256 - len('{"email":"a@example.com","password":""}')
    exact = '{"email":"a@example.com","password":"' + ("x" * pad_len) + '"}'
    assert len(exact.encode()) == 256
    assert c.post("/api/v1/auth/login", content=exact, headers={"Content-Type": "application/json"}).status_code != 413

    # Above limit (257 bytes) -> 413
    over = exact + " "
    r_413 = c.post("/api/v1/auth/login", content=over, headers={"Content-Type": "application/json"})
    assert r_413.status_code == 413
    assert r_413.json()["error_code"] == "payload_too_large"
    assert "request_id" in r_413.json()

    # Streaming / chunked body over limit -> 413
    def _gen():
        yield b"{" + b" " * 200
        yield b" " * 200 + b"}"

    r_chunk = c.post("/api/v1/auth/login", content=_gen(), headers={"Content-Type": "application/json", "Transfer-Encoding": "chunked"})
    assert r_chunk.status_code == 413

    # Invalid content type -> 415
    r_415 = c.post("/api/v1/auth/login", content="email=a@example.com", headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r_415.status_code == 415

    # Webhook above webhook limit (512 bytes) -> 413
    r_wh = c.post("/api/v1/webhooks/github", content=b"{" + b"a" * 600 + b"}", headers={"Content-Type": "application/json"})
    assert r_wh.status_code == 413
    get_settings.cache_clear()


def test_phase4c_4d_global_error_sanitization_request_id_and_redaction(monkeypatch):
    c = _make_app_client(
        monkeypatch,
        {
            "APP_ENV": "development",
            "ENABLE_HSTS": "false",
            "RATE_LIMIT_ENABLED": "false",
            "USE_CELERY_WORKERS": "false",
        },
    )
    # Dev HTTP does NOT emit HSTS
    r_dev = c.get("/api/v1/health")
    assert "strict-transport-security" not in r_dev.headers
    assert r_dev.headers.get("x-content-type-options") == "nosniff"
    assert r_dev.headers.get("x-frame-options") == "DENY"
    assert r_dev.headers.get("x-request-id")

    # Supplied valid request ID preserved
    r_valid_id = c.get("/api/v1/health", headers={"X-Request-ID": "trace-abc-123456"})
    assert r_valid_id.headers.get("x-request-id") == "trace-abc-123456"

    # Malformed request ID replaced safely
    r_bad_id = c.get("/api/v1/health", headers={"X-Request-ID": "bad\nheader<script>"})
    assert r_bad_id.headers.get("x-request-id") != "bad\nheader<script>"
    assert len(r_bad_id.headers.get("x-request-id", "")) >= 8

    # Validation error sanitized with request_id
    r_422 = c.post("/api/v1/auth/login", json={"email": "not-an-email"})
    assert r_422.status_code == 422
    assert r_422.json()["error_code"] == "validation_error"
    assert r_422.json()["request_id"] == r_422.headers.get("x-request-id")

    # Unexpected exception sanitized (no stack trace leaked)
    test_app = create_app()

    @test_app.get("/_boom")
    def _boom():
        raise RuntimeError("SECRET_SQL_PASSWORD_LEAK_CHECK")

    c_boom = TestClient(test_app, raise_server_exceptions=False)
    r_500 = c_boom.get("/_boom")
    assert r_500.status_code == 500
    assert r_500.json()["detail"] == "Internal server error."
    assert r_500.json()["error_code"] == "internal_error"
    assert "SECRET_SQL_PASSWORD_LEAK_CHECK" not in r_500.text
    assert "Traceback" not in r_500.text

    # Secret redaction helper
    sample = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc password=SuperSecret123 ssinv_xyz999 postgresql+psycopg://safescope:dbpass@pg/db"
    red = redact_secrets(sample)
    assert "SuperSecret123" not in red
    assert "eyJhbGciOiJIUzI1NiJ9" not in red
    assert "ssinv_xyz999" not in red
    assert "dbpass" not in red
    assert validate_or_create_request_id("bad!") != "bad!"
    get_settings.cache_clear()


def test_phase4f_rate_limiting_org_isolation_and_redis_fail_closed(monkeypatch):
    from fastapi import HTTPException
    from starlette.requests import Request as StarletteRequest

    def _req(ip: str = "203.0.113.5", xff: str | None = None):
        hdrs = [(b"x-forwarded-for", xff.encode())] if xff else []
        scope = {"type": "http", "method": "POST", "path": "/api/v1/auth/login", "headers": hdrs, "client": (ip, 1234)}
        return StarletteRequest(scope)

    rate_limiter.reset()
    reset_redis_client()
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("RATE_LIMIT_BACKEND", "memory")
    monkeypatch.setenv("TRUSTED_PROXIES", "127.0.0.1")
    get_settings.cache_clear()

    # Spoofed X-Forwarded-For from untrusted IP ignored; 3rd hit triggers 429 with Retry-After
    enforce_rate_limit(_req("198.51.100.1", xff="1.1.1.1"), "scan_trigger", 2, 60, organization_id=1)
    enforce_rate_limit(_req("198.51.100.1", xff="2.2.2.2"), "scan_trigger", 2, 60, organization_id=1)
    with pytest.raises(HTTPException) as exc_info:
        enforce_rate_limit(_req("198.51.100.1", xff="3.3.3.3"), "scan_trigger", 2, 60, organization_id=1)
    assert exc_info.value.status_code == 429
    assert int(exc_info.value.headers["Retry-After"]) >= 1

    # Different org + IP NOT exhausted by Org 1
    enforce_rate_limit(_req("198.51.100.2"), "scan_trigger", 2, 60, organization_id=2)

    # Strict Redis mode: sensitive auth scope fails CLOSED (503) when Redis unreachable
    monkeypatch.setenv("RATE_LIMIT_BACKEND", "redis")
    monkeypatch.setenv("RATE_LIMIT_FAIL_CLOSED_AUTH", "true")
    get_settings.cache_clear()
    with patch("app.core.rate_limit._redis_sliding_window", side_effect=ConnectionError("redis down")):
        with pytest.raises(HTTPException) as exc503:
            enforce_rate_limit(_req("198.51.100.9"), "auth_login", 5, 60, account_identifier="victim@example.com")
        assert exc503.value.status_code == 503
    get_settings.cache_clear()
