"""Verification tests for Enterprise v2.0 Phases 5, 7, 8, 9, and 10 hardening."""
import os
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

if "DATABASE_URL" not in os.environ:
    _TMP = tempfile.mkdtemp(prefix="safescope_p789_")
    os.environ["DATABASE_URL"] = f"sqlite:///{_TMP}/test.db"
    os.environ["REPORTS_DIR"] = f"{_TMP}/reports"
    os.environ["SEMGREP_ALLOWED_BASE_DIR"] = f"{_TMP}/workspaces"
    Path(os.environ["SEMGREP_ALLOWED_BASE_DIR"]).mkdir(parents=True, exist_ok=True)
os.environ.setdefault("SECRET_KEY", "test-jwt-secret-key-at-least-32-chars")
os.environ.setdefault("MFA_ENCRYPTION_KEY", "test-mfa-encryption-key-at-least-32-chars")
os.environ.setdefault("WEBHOOK_ENCRYPTION_KEY", "test-webhook-encryption-key-at-least-32-chars")
os.environ.setdefault("GITHUB_WEBHOOK_SECRET", "test-webhook-secret")
os.environ.setdefault("USE_CELERY_WORKERS", "false")

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.core.config import get_settings  # noqa: E402
get_settings.cache_clear()

from app.core.database import init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.services.celery_app import celery_app, run_dast_job_task, run_sast_job_task  # noqa: E402

init_db()
client = TestClient(app)


@pytest.fixture(autouse=True)
def _p789_env(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "test-webhook-secret")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_metrics_endpoint_admin_only_and_prometheus_format():
    # Unauthenticated -> 401
    assert client.get("/api/v1/metrics").status_code == 401

    # Register isolated org admin + viewer
    adm = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Metrics Admin",
            "email": "p9_metrics_admin@example.com",
            "password": "StrongPassword123!",
            "organization_name": "P9 Metrics Org",
        },
    )
    if adm.status_code == 409:
        adm = client.post("/api/v1/auth/login", json={"email": "p9_metrics_admin@example.com", "password": "StrongPassword123!"})
    assert adm.status_code in (200, 201), adm.text
    adm_hdr = {"Authorization": f"Bearer {adm.json()['access_token']}"}

    viewer = client.post(
        "/api/v1/users",
        headers=adm_hdr,
        json={"full_name": "Metrics Viewer", "email": "p9_metrics_viewer@example.com", "password": "StrongPassword123!", "role": "viewer"},
    )
    if viewer.status_code == 201:
        v_login = client.post("/api/v1/auth/login", json={"email": "p9_metrics_viewer@example.com", "password": "StrongPassword123!"})
    else:
        v_login = client.post("/api/v1/auth/login", json={"email": "p9_metrics_viewer@example.com", "password": "StrongPassword123!"})
    v_hdr = {"Authorization": f"Bearer {v_login.json()['access_token']}"}

    # Non-admin denied
    assert client.get("/api/v1/metrics", headers=v_hdr).status_code == 403

    # Admin gets Prometheus text metrics with zero PII
    r = client.get("/api/v1/metrics", headers=adm_hdr)
    assert r.status_code == 200
    assert "text/plain" in r.headers.get("content-type", "")
    body = r.text
    assert "safescope_findings_total" in body
    assert "safescope_scan_jobs_total" in body
    assert "p9_metrics_admin@example.com" not in body


def test_opaque_webhook_route_uses_webhook_body_limit(monkeypatch):
    # API limit = 256B, webhook limit = 1024B
    monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "256")
    monkeypatch.setenv("MAX_WEBHOOK_BODY_BYTES", "1024")
    get_settings.cache_clear()

    mid_body = b'{"x":"' + (b"a" * 400) + b'"}'
    # Regular API route rejects >256B with 413
    r_api = client.post("/api/v1/auth/login", content=mid_body, headers={"Content-Type": "application/json"})
    assert r_api.status_code == 413

    # Opaque per-repo webhook route allows 400B (<1024B), returning 401 for bad route/sig instead of 413
    r_wh = client.post(
        "/api/v1/webhooks/github/" + ("a" * 40),
        content=mid_body,
        headers={"Content-Type": "application/json"},
    )
    assert r_wh.status_code == 401

    # Opaque route still rejects >1024B with 413
    huge_body = b'{"x":"' + (b"a" * 1200) + b'"}'
    r_wh_big = client.post(
        "/api/v1/webhooks/github/" + ("a" * 40),
        content=huge_body,
        headers={"Content-Type": "application/json"},
    )
    assert r_wh_big.status_code == 413


def test_celery_resilience_settings():
    assert celery_app.conf.task_acks_late is True
    assert celery_app.conf.task_reject_on_worker_lost is True
    assert celery_app.conf.worker_max_tasks_per_child == 50
    assert celery_app.conf.broker_connection_retry_on_startup is True
    assert run_sast_job_task.max_retries == 3
    assert run_sast_job_task.retry_backoff is True
    assert run_sast_job_task.retry_jitter is True
    assert run_dast_job_task.max_retries == 3
    assert run_dast_job_task.retry_backoff is True
    assert run_dast_job_task.retry_jitter is True


def test_infrastructure_hardening_files():
    backend_df = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER safescope:safescope" in backend_df
    assert "semgrep>=1.100,<2.0" in backend_df

    prod_compose = (REPO_ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert "cap_drop:" in prod_compose
    assert "no-new-privileges:true" in prod_compose
    assert "mem_limit:" in prod_compose
    assert "pids_limit:" in prod_compose
    assert "read_only: true" in prod_compose
    assert "ENABLE_API_DOCS: \"false\"" in prod_compose
    assert "ENABLE_HSTS: \"true\"" in prod_compose
    assert "POSTGRES_PASSWORD" not in prod_compose
    assert "MIGRATION_DATABASE_URL" not in prod_compose

    base_compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    # Ensure runtime services never declare POSTGRES_PASSWORD or MIGRATION_DATABASE_URL
    backend_section = base_compose.split("  backend:")[1].split("  worker:")[0]
    worker_section = base_compose.split("  worker:")[1].split("  # Explicit one-shot")[0]
    assert "POSTGRES_PASSWORD:" not in backend_section
    assert "MIGRATION_DATABASE_URL:" not in backend_section
    assert "POSTGRES_PASSWORD:" not in worker_section
    assert "MIGRATION_DATABASE_URL:" not in worker_section
