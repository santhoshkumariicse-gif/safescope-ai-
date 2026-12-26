"""Phase 6A security tests: per-repository GitHub webhook routing, HMAC rotation, identity checks, dedup, failure safety, and Celery guard."""
import concurrent.futures
import hashlib
import hmac
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

if "DATABASE_URL" not in os.environ:
    _TMP = tempfile.mkdtemp(prefix="safescope_p6wh_")
    os.environ["DATABASE_URL"] = f"sqlite:///{_TMP}/test.db"
    os.environ["REPORTS_DIR"] = f"{_TMP}/reports"
    os.environ["SEMGREP_ALLOWED_BASE_DIR"] = f"{_TMP}/workspaces"
    Path(os.environ["SEMGREP_ALLOWED_BASE_DIR"]).mkdir(parents=True, exist_ok=True)
os.environ.setdefault("SECRET_KEY", "test-jwt-secret-key-at-least-32-chars")
os.environ.setdefault("MFA_ENCRYPTION_KEY", "test-mfa-encryption-key-at-least-32-chars")
os.environ.setdefault("WEBHOOK_ENCRYPTION_KEY", "test-webhook-encryption-key-at-least-32-chars")
os.environ.setdefault("GITHUB_WEBHOOK_SECRET", "test-webhook-secret")
os.environ.setdefault("USE_CELERY_WORKERS", "false")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import get_settings  # noqa: E402
get_settings.cache_clear()

from app.core.database import SessionLocal, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.models import GitHubEvent, Repository, ScanJob  # noqa: E402
from app.services.event_manager import execute_sast_job  # noqa: E402
from app.services.webhook_crypto import encrypt_webhook_secret, decrypt_webhook_secret  # noqa: E402

init_db()
client = TestClient(app)


def _sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def _phase6_wh_env(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "test-webhook-secret")
    monkeypatch.setenv("WEBHOOK_ENCRYPTION_KEY", "test-webhook-encryption-key-at-least-32-chars")
    monkeypatch.setenv("WEBHOOK_PREVIOUS_ENCRYPTION_KEYS", "")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("USE_CELERY_WORKERS", "false")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _create_org_admin(email: str, org_name: str) -> tuple[str, int]:
    r = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "P6 Admin",
            "email": email,
            "password": "StrongPassword123!",
            "organization_name": org_name,
        },
    )
    if r.status_code == 409:
        r = client.post("/api/v1/auth/login", json={"email": email, "password": "StrongPassword123!"})
    assert r.status_code in (200, 201), r.text
    return r.json()["access_token"], r.json()["user"]["organization_id"]


def test_webhook_secret_crypto_roundtrip_and_aad():
    ct = encrypt_webhook_secret("sswh_test_secret_123", associated_data="org:1:repo:9")
    assert ct.startswith("whv1:")
    assert "sswh_test_secret_123" not in ct
    assert decrypt_webhook_secret(ct, associated_data="org:1:repo:9") == "sswh_test_secret_123"
    with pytest.raises(ValueError):
        decrypt_webhook_secret(ct, associated_data="org:2:repo:9")


def test_webhook_secret_key_rotation(monkeypatch):
    old_key = "old-webhook-master-key-at-least-32-chars"
    new_key = "new-webhook-master-key-at-least-32-chars"
    monkeypatch.setenv("WEBHOOK_ENCRYPTION_KEY", old_key)
    get_settings.cache_clear()
    ct = encrypt_webhook_secret("sswh_rotated_ok", associated_data="org:5:repo:2")

    monkeypatch.setenv("WEBHOOK_ENCRYPTION_KEY", new_key)
    monkeypatch.setenv("WEBHOOK_PREVIOUS_ENCRYPTION_KEYS", old_key)
    get_settings.cache_clear()
    assert decrypt_webhook_secret(ct, associated_data="org:5:repo:2") == "sswh_rotated_ok"


def test_per_repo_webhook_lifecycle_identity_and_isolation():
    tok_a, org_a = _create_org_admin("p6wh_a@example.com", "P6 Webhook Org A")
    tok_b, org_b = _create_org_admin("p6wh_b@example.com", "P6 Webhook Org B")
    hdr_a = {"Authorization": f"Bearer {tok_a}"}
    hdr_b = {"Authorization": f"Bearer {tok_b}"}

    # Register repo A and repo B
    ra = client.post(
        "/api/v1/repositories",
        headers=hdr_a,
        json={
            "name": "p6-repo-a",
            "github_url": "https://github.com/acme-a/p6-repo-a",
            "github_repo_id": 910001,
            "github_owner_login": "acme-a",
            "is_authorized": True,
        },
    )
    assert ra.status_code == 201, ra.text
    repo_a_id = ra.json()["id"]

    rb = client.post(
        "/api/v1/repositories",
        headers=hdr_b,
        json={
            "name": "p6-repo-b",
            "github_url": "https://github.com/acme-b/p6-repo-b",
            "github_repo_id": 920002,
            "github_owner_login": "acme-b",
            "is_authorized": True,
        },
    )
    assert rb.status_code == 201, rb.text
    repo_b_id = rb.json()["id"]

    # Org B cannot configure Org A's webhook
    r_cross = client.post(f"/api/v1/repositories/{repo_a_id}/webhook", headers=hdr_b, json={})
    assert r_cross.status_code == 404

    # Configure per-repo webhooks
    wa = client.post(
        f"/api/v1/repositories/{repo_a_id}/webhook",
        headers=hdr_a,
        json={"github_repo_id": 910001, "github_owner_login": "acme-a"},
    )
    assert wa.status_code == 200, wa.text
    path_a = wa.json()["webhook_path"]
    secret_a = wa.json()["webhook_secret"]
    assert secret_a.startswith("sswh_")

    # GET never exposes secret
    get_status = client.get(f"/api/v1/repositories/{repo_a_id}/webhook", headers=hdr_a)
    assert get_status.status_code == 200
    assert "webhook_secret" not in get_status.json()
    assert get_status.json()["webhook_active"] is True

    wb = client.post(
        f"/api/v1/repositories/{repo_b_id}/webhook",
        headers=hdr_b,
        json={"github_repo_id": 920002, "github_owner_login": "acme-b"},
    )
    secret_b = wb.json()["webhook_secret"]

    def _jobs_for_repo(rid: int) -> int:
        with SessionLocal() as db:
            return db.query(ScanJob).filter(ScanJob.repository_id == rid).count()

    valid_payload = {
        "ref": "refs/heads/main",
        "after": "1111111111111111111111111111111111111111",
        "repository": {
            "id": 910001,
            "full_name": "acme-a/p6-repo-a",
            "owner": {"login": "acme-a"},
        },
        "commits": [{"added": ["app.py"], "modified": [], "removed": []}],
    }
    raw_valid = json.dumps(valid_payload).encode("utf-8")

    # 1. Missing signature -> 401, no job
    r = client.post(path_a, content=raw_valid, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-miss-sig"})
    assert r.status_code == 401
    # 2. Malformed signature -> 401
    r = client.post(path_a, content=raw_valid, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-mal-sig", "X-Hub-Signature-256": "md5=abc"})
    assert r.status_code == 401
    # 3. Repo B's secret used against Repo A's route -> 401
    r = client.post(path_a, content=raw_valid, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-wrong-repo", "X-Hub-Signature-256": _sign(raw_valid, secret_b)})
    assert r.status_code == 401
    # 4. Global secret MUST NOT bypass Repo A's per-repo secret on legacy route -> 401
    r = client.post("/api/v1/webhooks/github", content=raw_valid, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-global-bypass", "X-Hub-Signature-256": _sign(raw_valid, "test-webhook-secret")})
    assert r.status_code == 401
    # 5. Unsupported event -> 400
    r = client.post(path_a, content=raw_valid, headers={"Content-Type": "application/json", "X-GitHub-Event": "star", "X-GitHub-Delivery": "p6-bad-ev", "X-Hub-Signature-256": _sign(raw_valid, secret_a)})
    assert r.status_code == 400
    # 6. Missing delivery ID -> 400
    r = client.post(path_a, content=raw_valid, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-Hub-Signature-256": _sign(raw_valid, secret_a)})
    assert r.status_code == 400
    # 7. Malformed JSON -> 400
    bad_json = b"{not-json"
    r = client.post(path_a, content=bad_json, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-bad-json", "X-Hub-Signature-256": _sign(bad_json, secret_a)})
    assert r.status_code == 400
    # 8. Oversized body -> 413
    big_body = b'{"x":"' + (b"a" * (5 * 1024 * 1024 + 64)) + b'"}'
    r = client.post(path_a, content=big_body, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-big", "X-Hub-Signature-256": _sign(big_body, secret_a)})
    assert r.status_code == 413
    # 9. Wrong numeric repo ID -> 403
    wrong_id = json.dumps({**valid_payload, "repository": {**valid_payload["repository"], "id": 999999}}).encode("utf-8")
    r = client.post(path_a, content=wrong_id, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-wrong-id", "X-Hub-Signature-256": _sign(wrong_id, secret_a)})
    assert r.status_code == 403
    # 10. Owner mismatch -> 403
    wrong_owner = json.dumps({**valid_payload, "repository": {**valid_payload["repository"], "owner": {"login": "evil"}}}).encode("utf-8")
    r = client.post(path_a, content=wrong_owner, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-wrong-owner", "X-Hub-Signature-256": _sign(wrong_owner, secret_a)})
    assert r.status_code == 403
    # 11. Forged organization_id in payload -> 403
    forged_org = json.dumps({**valid_payload, "organization_id": org_b}).encode("utf-8")
    r = client.post(path_a, content=forged_org, headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-forged-org", "X-Hub-Signature-256": _sign(forged_org, secret_a)})
    assert r.status_code == 403

    assert _jobs_for_repo(repo_a_id) == 0, "No rejected webhook may enqueue any scan job"
    assert _jobs_for_repo(repo_b_id) == 0

    # 12. Valid ping -> ping_ok, zero jobs
    ping_raw = json.dumps({"zen": "Keep it logically awesome.", "repository": {"id": 910001, "full_name": "acme-a/p6-repo-a", "owner": {"login": "acme-a"}}}).encode("utf-8")
    r = client.post(path_a, content=ping_raw, headers={"Content-Type": "application/json", "X-GitHub-Event": "ping", "X-GitHub-Delivery": "p6-ping-1", "X-Hub-Signature-256": _sign(ping_raw, secret_a)})
    assert r.status_code == 200 and r.json()["status"] == "ping_ok"
    assert _jobs_for_repo(repo_a_id) == 0

    # 13. Valid push (mock dispatch_sast_job so no Semgrep needed) + duplicate + concurrent duplicate
    fake_job = ScanJob(organization_id=org_a, scan_type="sast", status="queued", trigger_source="github_push", repository_id=repo_a_id)
    with SessionLocal() as db:
        db.add(fake_job)
        db.commit()
        db.refresh(fake_job)
        fake_job_id = fake_job.id

    with patch("app.api.webhooks.dispatch_sast_job", return_value=fake_job) as mock_dispatch:
        def _send_dup(_):
            return client.post(
                path_a,
                content=raw_valid,
                headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-valid-push-1", "X-Hub-Signature-256": _sign(raw_valid, secret_a)},
            )
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            responses = list(ex.map(_send_dup, range(5)))
        statuses = [res.json().get("status") for res in responses if res.status_code == 200]
        assert statuses.count("scan_triggered") == 1
        assert statuses.count("duplicate_ignored") == 4
        assert mock_dispatch.call_count == 1

    # 14. Dispatch / Redis failure -> 503 and marked dispatch_failed (not silently successful)
    with patch("app.api.webhooks.dispatch_sast_job", side_effect=RuntimeError("Redis down")):
        r_fail = client.post(
            path_a,
            content=raw_valid,
            headers={"Content-Type": "application/json", "X-GitHub-Event": "push", "X-GitHub-Delivery": "p6-redis-fail", "X-Hub-Signature-256": _sign(raw_valid, secret_a)},
        )
        assert r_fail.status_code == 503
    with SessionLocal() as db:
        ev = db.query(GitHubEvent).filter(GitHubEvent.delivery_id == "p6-redis-fail").first()
        assert ev is not None and ev.processing_status == "dispatch_failed"

    # 15. Secret rotation keeps previous secret working briefly until next rotation/revoke
    rot = client.post(f"/api/v1/repositories/{repo_a_id}/webhook/rotate", headers=hdr_a)
    assert rot.status_code == 200
    secret_a2 = rot.json()["webhook_secret"]
    assert secret_a2 != secret_a
    assert rot.json()["has_previous_secret"] is True

    r_prev = client.post(path_a, content=ping_raw, headers={"Content-Type": "application/json", "X-GitHub-Event": "ping", "X-GitHub-Delivery": "p6-ping-prev", "X-Hub-Signature-256": _sign(ping_raw, secret_a)})
    assert r_prev.status_code == 200
    r_new = client.post(path_a, content=ping_raw, headers={"Content-Type": "application/json", "X-GitHub-Event": "ping", "X-GitHub-Delivery": "p6-ping-new", "X-Hub-Signature-256": _sign(ping_raw, secret_a2)})
    assert r_new.status_code == 200

    # 16. Disabled repo rejected
    with SessionLocal() as db:
        ra_db = db.get(Repository, repo_a_id)
        ra_db.is_active = False
        db.commit()
    r_disabled = client.post(path_a, content=ping_raw, headers={"Content-Type": "application/json", "X-GitHub-Event": "ping", "X-GitHub-Delivery": "p6-disabled", "X-Hub-Signature-256": _sign(ping_raw, secret_a2)})
    assert r_disabled.status_code == 401
    # Re-enable then revoke
    with SessionLocal() as db:
        ra_db = db.get(Repository, repo_a_id)
        ra_db.is_active = True
        db.commit()
    rev = client.post(f"/api/v1/repositories/{repo_a_id}/webhook/revoke", headers=hdr_a)
    assert rev.status_code == 200 and rev.json()["webhook_active"] is False
    r_rev = client.post(path_a, content=ping_raw, headers={"Content-Type": "application/json", "X-GitHub-Event": "ping", "X-GitHub-Delivery": "p6-revoked", "X-Hub-Signature-256": _sign(ping_raw, secret_a2)})
    assert r_rev.status_code == 401

    # 17. Celery/worker independent expected_repository_id mismatch check
    with SessionLocal() as db:
        with pytest.raises(PermissionError):
            execute_sast_job(db, fake_job_id, expected_repository_id=repo_b_id)
