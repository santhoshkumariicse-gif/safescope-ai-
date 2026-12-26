"""Phase 6B security tests: DNS TXT website ownership verification, lifecycle, expiry, concurrency, and cross-org isolation."""
import concurrent.futures
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
import pytest
from fastapi.testclient import TestClient

if "DATABASE_URL" not in os.environ:
    _TMP = tempfile.mkdtemp(prefix="safescope_p6own_")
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
from app.models.models import Website, WebsiteVerificationChallenge  # noqa: E402
from app.services.ownership_verifier import verify_dns_txt_challenge  # noqa: E402

init_db()
client = TestClient(app)


@pytest.fixture(autouse=True)
def _phase6_own_env(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("ZAP_ALLOW_LOCAL_TESTING_TARGETS", "false")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _org_admin(email: str, org_name: str) -> str:
    r = client.post(
        "/api/v1/auth/register",
        json={"full_name": "Own Admin", "email": email, "password": "StrongPassword123!", "organization_name": org_name},
    )
    if r.status_code == 409:
        r = client.post("/api/v1/auth/login", json={"email": email, "password": "StrongPassword123!"})
    assert r.status_code in (200, 201), r.text
    return r.json()["access_token"]


def _fake_txt_resolver(records_by_name: dict[str, list[str]], exc=None):
    res = MagicMock()

    def _resolve(name, rtype):
        if exc is not None:
            raise exc
        if rtype != "TXT" or name not in records_by_name:
            raise dns.resolver.NXDOMAIN()
        return [SimpleNamespace(strings=[v.encode("utf-8")]) for v in records_by_name[name]]

    res.resolve.side_effect = _resolve
    return res


def test_dns_txt_unit_cases():
    token = "ssv_unit_token_1234567890abcdef"
    with patch("app.services.ownership_verifier.resolve_and_validate_public_ips", return_value=["93.184.216.34"]):
        # Exact match
        ok, _ = verify_dns_txt_challenge(
            "app.example.com",
            token,
            resolver=_fake_txt_resolver({"_safescope-verify.app.example.com": [token]}),
        )
        assert ok is True

        # Multi-TXT record match
        ok, _ = verify_dns_txt_challenge(
            "app.example.com",
            token,
            resolver=_fake_txt_resolver({"_safescope-verify.app.example.com": ["v=spf1 -all", f"safescope-verification={token}"]}),
        )
        assert ok is True

        # Wrong token
        ok, _ = verify_dns_txt_challenge(
            "app.example.com",
            token,
            resolver=_fake_txt_resolver({"_safescope-verify.app.example.com": ["ssv_wrong"]}),
        )
        assert ok is False

        # Parent domain record only MUST fail
        ok, _ = verify_dns_txt_challenge(
            "app.example.com",
            token,
            resolver=_fake_txt_resolver({"_safescope-verify.example.com": [token]}),
        )
        assert ok is False

        # NXDOMAIN / NoAnswer / Timeout / SERVFAIL
        for err in (
            dns.resolver.NXDOMAIN(),
            dns.resolver.NoAnswer(),
            dns.exception.Timeout(),
            dns.resolver.NoNameservers(),
        ):
            ok, _ = verify_dns_txt_challenge("app.example.com", token, resolver=_fake_txt_resolver({}, exc=err))
            assert ok is False

    # Mixed public + private IP resolution rejected
    mixed = [
        (2, 1, 6, "", ("93.184.216.34", 443)),
        (2, 1, 6, "", ("10.0.0.5", 443)),
    ]
    with patch("app.services.ownership_verifier.socket.getaddrinfo", return_value=mixed):
        ok, msg = verify_dns_txt_challenge("rebind.example.com", token, resolver=_fake_txt_resolver({}))
        assert ok is False and "Private" in msg

    # Prohibited IP literal rejected
    ok, _ = verify_dns_txt_challenge("127.0.0.1", token)
    assert ok is False


def test_website_challenge_lifecycle_and_security():
    tok_a = _org_admin("p6own_a@example.com", "P6 Own Org A")
    tok_b = _org_admin("p6own_b@example.com", "P6 Own Org B")
    hdr_a = {"Authorization": f"Bearer {tok_a}"}
    hdr_b = {"Authorization": f"Bearer {tok_b}"}

    # Forged ownership_verified field rejected (extra="forbid")
    r_forged = client.post(
        "/api/v1/websites",
        headers=hdr_a,
        json={"name": "Forged", "url": "https://staging.example.com", "environment": "staging", "ownership_verified": True},
    )
    assert r_forged.status_code == 422

    ws = client.post(
        "/api/v1/websites",
        headers=hdr_a,
        json={"name": "Staging App", "url": "https://staging.example.com", "environment": "staging"},
    )
    assert ws.status_code == 201, ws.text
    site_id = ws.json()["id"]
    assert ws.json()["verification_token"] is None  # hidden for non-lab targets

    # Self-echo /verify MUST fail for non-local_lab target
    r_echo = client.post(f"/api/v1/websites/{site_id}/verify", headers=hdr_a, json={"verification_token": "anything-long-enough"})
    assert r_echo.status_code == 400

    # Create DNS TXT challenge
    ch = client.post(f"/api/v1/websites/{site_id}/challenges/dns-txt", headers=hdr_a)
    assert ch.status_code == 201, ch.text
    ch_id = ch.json()["id"]
    expected_tok = ch.json()["expected_value"]
    assert ch.json()["record_name"] == "_safescope-verify.staging.example.com"

    # Cross-org access denied
    assert client.get(f"/api/v1/websites/{site_id}/challenges", headers=hdr_b).status_code == 404
    assert client.post(f"/api/v1/websites/{site_id}/challenges/{ch_id}/verify", headers=hdr_b, json={"verification_token": expected_tok}).status_code == 404

    # Listing challenges never reveals plaintext token or hash
    listed = client.get(f"/api/v1/websites/{site_id}/challenges", headers=hdr_a)
    assert listed.status_code == 200
    assert "token_hash" not in listed.json()[0]
    assert "expected_value" not in listed.json()[0]

    # DB stores only hash, never plaintext token
    with SessionLocal() as db:
        row = db.get(WebsiteVerificationChallenge, ch_id)
        assert row is not None and expected_tok not in row.token_hash

    # Expired challenge rejected
    with SessionLocal() as db:
        row = db.get(WebsiteVerificationChallenge, ch_id)
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    r_exp = client.post(f"/api/v1/websites/{site_id}/challenges/{ch_id}/verify", headers=hdr_a, json={"verification_token": expected_tok})
    assert r_exp.status_code == 400

    # New challenge revokes prior pending; revoke test
    ch2 = client.post(f"/api/v1/websites/{site_id}/challenges/dns-txt", headers=hdr_a)
    ch2_id = ch2.json()["id"]
    tok2 = ch2.json()["expected_value"]
    assert client.post(f"/api/v1/websites/{site_id}/challenges/{ch2_id}/revoke", headers=hdr_a).status_code == 200
    assert client.post(f"/api/v1/websites/{site_id}/challenges/{ch2_id}/verify", headers=hdr_a, json={"verification_token": tok2}).status_code == 409

    # Valid concurrent verify: exactly 1 succeeds (single-use atomic consume)
    ch3 = client.post(f"/api/v1/websites/{site_id}/challenges/dns-txt", headers=hdr_a)
    ch3_id = ch3.json()["id"]
    tok3 = ch3.json()["expected_value"]
    with patch("app.api.websites.verify_dns_txt_challenge", return_value=(True, "DNS TXT record verified.")):
        def _do_verify(_):
            return client.post(
                f"/api/v1/websites/{site_id}/challenges/{ch3_id}/verify",
                headers=hdr_a,
                json={"verification_token": tok3},
            ).status_code
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            codes = list(ex.map(_do_verify, range(4)))
    assert codes.count(200) == 1
    assert codes.count(409) == 3

    # Reuse of verified challenge rejected
    assert client.post(f"/api/v1/websites/{site_id}/challenges/{ch3_id}/verify", headers=hdr_a, json={"verification_token": tok3}).status_code == 409

    # Changing hostname invalidates ownership_verified and revokes pending challenges
    with SessionLocal() as db:
        assert db.get(Website, site_id).ownership_verified is True
    ch4 = client.post(f"/api/v1/websites/{site_id}/challenges/dns-txt", headers=hdr_a)
    ch4_id = ch4.json()["id"]
    upd = client.patch(f"/api/v1/websites/{site_id}", headers=hdr_a, json={"url": "https://other.example.com"})
    assert upd.status_code == 200
    assert upd.json()["ownership_verified"] is False
    with SessionLocal() as db:
        assert db.get(WebsiteVerificationChallenge, ch4_id).status == "revoked"
