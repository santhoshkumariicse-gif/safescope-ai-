import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
import jwt
import pytest
from fastapi.testclient import TestClient

# Ensure isolated test environment BEFORE importing app modules
TEST_TMP = tempfile.mkdtemp(prefix="safescope_b1_")
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_TMP}/b1.db"
os.environ["REPORTS_DIR"] = f"{TEST_TMP}/reports"
os.environ["SEMGREP_ALLOWED_BASE_DIR"] = f"{TEST_TMP}/workspaces"
os.environ["SECRET_KEY"] = "b1-test-jwt-secret-key-at-least-32-chars-long"
os.environ["MFA_ENCRYPTION_KEY"] = "b1-test-mfa-encryption-key-distinct-32-chars"
os.environ["ACCESS_TOKEN_EXPIRE_MINUTES"] = "15"
os.environ["GITHUB_WEBHOOK_SECRET"] = "b1-test-webhook-secret"
os.environ["RATE_LIMIT_ENABLED"] = "false"
os.environ["USE_CELERY_WORKERS"] = "false"
os.environ["COOKIE_SECURE"] = "false"

Path(os.environ["SEMGREP_ALLOWED_BASE_DIR"]).mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import Settings, get_settings  # noqa: E402
get_settings.cache_clear()

from app.core.database import SessionLocal, init_db  # noqa: E402
from app.core.security import create_access_token, hash_opaque_token  # noqa: E402
from app.main import app  # noqa: E402
from app.models.models import OrganizationInvite, RefreshToken, User  # noqa: E402
from app.services.mfa_service import (  # noqa: E402
    _derive_v1_subkeys,
    _totp_at_step,
    _v1_keystream,
    decrypt_mfa_secret,
    decrypt_mfa_secret_with_meta,
    encrypt_mfa_secret,
)
from app.services.sast_service import clone_repo_temporarily, resolve_safe_repo_path  # noqa: E402

init_db()
client = TestClient(app)


@pytest.fixture(autouse=True)
def _ensure_b1_env(monkeypatch):
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "b1-test-webhook-secret")
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", "b1-test-mfa-encryption-key-distinct-32-chars")
    monkeypatch.setenv("SECRET_KEY", "b1-test-jwt-secret-key-at-least-32-chars-long")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _register_org(name: str, email: str, password: str = "StrongPassword123"):
    r = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": f"{name} Admin",
            "email": email,
            "password": password,
            "organization_name": name,
        },
    )
    assert r.status_code == 201, r.text
    return r


def test_ent_c01_registration_blocks_default_org_autojoin_and_validates_invites():
    # Bootstrap first user creates Org One
    r1 = _register_org("Org One", "org1@example.com")
    org1_id = r1.json()["user"]["organization_id"]
    h1 = {"Authorization": f"Bearer {r1.json()['access_token']}"}

    # Public registration with neither organization_name nor invite_token MUST FAIL
    r_no_org = client.post(
        "/api/v1/auth/register",
        json={"full_name": "Intruder", "email": "intruder@example.com", "password": "StrongPassword123"},
    )
    assert r_no_org.status_code == 400

    # Forged organization_id field rejected (extra="forbid")
    r_extra = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Intruder",
            "email": "intruder2@example.com",
            "password": "StrongPassword123",
            "organization_id": org1_id,
        },
    )
    assert r_extra.status_code == 422

    # Registering with the SAME org name creates a separate isolated workspace (never joins Org One)
    r_same = _register_org("Org One", "other-org1@example.com")
    assert r_same.json()["user"]["organization_id"] != org1_id

    # Admin invite flow works once, binds email & role, and rejects reuse/mismatch/expiry
    inv = client.post(
        "/api/v1/users/invites",
        headers=h1,
        json={"email": "invited-viewer@example.com", "role": "viewer", "expires_hours": 24},
    )
    assert inv.status_code == 201
    tok = inv.json()["invite_token"]
    # Stored ONLY hashed
    db = SessionLocal()
    try:
        row = db.query(OrganizationInvite).filter(OrganizationInvite.id == inv.json()["id"]).first()
        assert row.token_hash == hash_opaque_token(tok)
        assert row.token_hash != tok
    finally:
        db.close()

    # Wrong email rejected
    r_wrong = client.post(
        "/api/v1/auth/register",
        json={"full_name": "Wrong Email", "email": "stealer@example.com", "password": "StrongPassword123", "invite_token": tok},
    )
    assert r_wrong.status_code == 403

    # Correct email succeeds in Org One as viewer
    r_ok = client.post(
        "/api/v1/auth/register",
        json={"full_name": "Invited Viewer", "email": "invited-viewer@example.com", "password": "StrongPassword123", "invite_token": tok},
    )
    assert r_ok.status_code == 201
    assert r_ok.json()["user"]["organization_id"] == org1_id
    assert r_ok.json()["user"]["role"] == "viewer"

    # Reusing invite token rejected
    r_reuse = client.post(
        "/api/v1/auth/register",
        json={"full_name": "Second Try", "email": "invited-viewer@example.com", "password": "StrongPassword123", "invite_token": tok},
    )
    assert r_reuse.status_code in (403, 409)


def test_jwt_fail_closed_claims_algorithms_and_ttl():
    r = _register_org("JWT Org", "jwt-admin@example.com")
    user = r.json()["user"]
    tok = r.json()["access_token"]
    settings = get_settings()

    # Verify 15-minute access token lifetime
    decoded = jwt.decode(tok, settings.SECRET_KEY, algorithms=["HS256"])
    assert decoded["exp"] - decoded["iat"] == 900
    assert decoded["typ"] == "access"

    # Missing tv claim rejected
    no_tv = {k: v for k, v in decoded.items() if k != "tv"}
    bad_tv_tok = jwt.encode(no_tv, settings.SECRET_KEY, algorithm="HS256")
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bad_tv_tok}"}).status_code == 401

    # Missing org claim rejected
    no_org = {k: v for k, v in decoded.items() if k != "org"}
    bad_org_tok = jwt.encode(no_org, settings.SECRET_KEY, algorithm="HS256")
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bad_org_tok}"}).status_code == 401

    # Forged org claim rejected
    forged_org = {**decoded, "org": user["organization_id"] + 999}
    forged_tok = jwt.encode(forged_org, settings.SECRET_KEY, algorithm="HS256")
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {forged_tok}"}).status_code == 401

    # Wrong token type rejected
    wrong_typ = {**decoded, "typ": "mfa_challenge"}
    wrong_typ_tok = jwt.encode(wrong_typ, settings.SECRET_KEY, algorithm="HS256")
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {wrong_typ_tok}"}).status_code == 401

    # Expired token rejected
    expired_tok = create_access_token(user["id"], user["role"], user["organization_id"], 1, expires_minutes=-5)
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_tok}"}).status_code == 401

    # alg=none rejected
    none_tok = jwt.encode(decoded, "", algorithm="none")
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {none_tok}"}).status_code == 401

    # Disabled user rejected immediately
    db = SessionLocal()
    try:
        u = db.get(User, user["id"])
        u.is_active = False
        db.commit()
    finally:
        db.close()
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401


def test_refresh_token_rotation_csrf_and_reuse_family_revocation():
    c = TestClient(app)
    r = c.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Refresh User",
            "email": "refresh@example.com",
            "password": "StrongPassword123",
            "organization_name": "Refresh Org",
        },
    )
    assert r.status_code == 201
    set_cookie = r.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie or "httponly" in set_cookie.lower()

    old_refresh = c.cookies.get("safescope_refresh")
    csrf = c.cookies.get("safescope_csrf")
    assert old_refresh and csrf

    # Stored hashed only
    db = SessionLocal()
    try:
        row = db.query(RefreshToken).filter(RefreshToken.token_hash == hash_opaque_token(old_refresh)).first()
        assert row is not None and row.token_hash != old_refresh
    finally:
        db.close()

    # Missing CSRF header rejected
    assert c.post("/api/v1/auth/refresh").status_code == 403

    # Valid refresh rotates token
    r_rot = c.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert r_rot.status_code == 200
    new_refresh = c.cookies.get("safescope_refresh")
    new_csrf = c.cookies.get("safescope_csrf")
    assert new_refresh and new_refresh != old_refresh

    # Replaying old refresh token triggers reuse detection and revokes the entire family!
    c_replay = TestClient(app)
    c_replay.cookies.set("safescope_refresh", old_refresh, path="/api/v1/auth")
    c_replay.cookies.set("safescope_csrf", new_csrf, path="/")
    r_reuse = c_replay.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": new_csrf})
    assert r_reuse.status_code == 401
    assert "reuse" in r_reuse.json()["detail"].lower()

    # Now even the newer rotated token in that same family must fail
    r_after = c.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": new_csrf})
    assert r_after.status_code == 401


def test_login_temporary_lockout_without_enumeration():
    _register_org("Lock Org", "lockme@example.com", "CorrectPass123!")

    # Non-existent email and wrong password return identical generic message/status
    r_missing = client.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": "wrong"})
    r_wrong = client.post("/api/v1/auth/login", json={"email": "lockme@example.com", "password": "wrong"})
    assert r_missing.status_code == r_wrong.status_code == 401
    assert r_missing.json()["detail"] == r_wrong.json()["detail"]

    # Exceed LOGIN_MAX_FAILED_ATTEMPTS (5)
    for _ in range(4):
        client.post("/api/v1/auth/login", json={"email": "lockme@example.com", "password": "wrong"})

    # Even correct password fails uniformly during temporary lockout
    r_locked = client.post("/api/v1/auth/login", json={"email": "lockme@example.com", "password": "CorrectPass123!"})
    assert r_locked.status_code == 401
    assert r_locked.json()["detail"] == r_missing.json()["detail"]

    # Once temporary cooldown expires, user recovers cleanly (no permanent DoS lockout)
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.email == "lockme@example.com").first()
        u.locked_until = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()

    r_recovered = client.post("/api/v1/auth/login", json={"email": "lockme@example.com", "password": "CorrectPass123!"})
    assert r_recovered.status_code == 200 and r_recovered.json()["access_token"]


def test_totp_mfa_enrollment_encryption_replay_recovery_and_disable():
    import base64
    import hashlib
    import hmac
    import secrets as py_secrets

    # AES-256-GCM v2: unique nonces, AAD binding, tamper detection
    ct1 = encrypt_mfa_secret("JBSWY3DPEHPK3PXP", associated_data="user:1")
    ct2 = encrypt_mfa_secret("JBSWY3DPEHPK3PXP", associated_data="user:1")
    assert ct1 != ct2 and ct1.startswith("v2:") and ct2.startswith("v2:")
    assert decrypt_mfa_secret(ct1, associated_data="user:1") == "JBSWY3DPEHPK3PXP"
    # Wrong AAD MUST fail authentication
    with pytest.raises(ValueError):
        decrypt_mfa_secret(ct1, associated_data="user:2")
    # Tampered ciphertext MUST fail authentication
    tampered = ct1[:-2] + ("AA" if ct1[-2:] != "AA" else "BB")
    with pytest.raises(ValueError):
        decrypt_mfa_secret(tampered, associated_data="user:1")

    # Key rotation: retired key via MFA_PREVIOUS_ENCRYPTION_KEYS decrypts and signals re-encryption
    old_key = "old-retired-mfa-encryption-key-32-chars-ok"
    new_key = os.environ["MFA_ENCRYPTION_KEY"]
    os.environ["MFA_ENCRYPTION_KEY"] = old_key
    get_settings.cache_clear()
    ct_old = encrypt_mfa_secret("JBSWY3DPEHPK3PXP", associated_data="user:77")
    # Legacy v1: ciphertext readability check
    enc_k, mac_k = _derive_v1_subkeys(old_key)
    nonce = py_secrets.token_bytes(16)
    pt_b = b"JBSWY3DPEHPK3PXP"
    ct_b = bytes(a ^ b for a, b in zip(pt_b, _v1_keystream(enc_k, nonce, len(pt_b))))
    tag_b = hmac.new(mac_k, b"v1" + nonce + ct_b, hashlib.sha256).digest()
    ct_v1 = "v1:" + base64.urlsafe_b64encode(nonce + tag_b + ct_b).decode("ascii")

    os.environ["MFA_ENCRYPTION_KEY"] = new_key
    os.environ["MFA_PREVIOUS_ENCRYPTION_KEYS"] = old_key
    get_settings.cache_clear()
    try:
        dec_old, needs_re_old = decrypt_mfa_secret_with_meta(ct_old, associated_data="user:77")
        assert dec_old == "JBSWY3DPEHPK3PXP" and needs_re_old is True
        dec_v1, needs_re_v1 = decrypt_mfa_secret_with_meta(ct_v1, associated_data="user:77")
        assert dec_v1 == "JBSWY3DPEHPK3PXP" and needs_re_v1 is True
    finally:
        os.environ.pop("MFA_PREVIOUS_ENCRYPTION_KEYS", None)
        get_settings.cache_clear()

    r = _register_org("MFA Org", "mfa@example.com", "MfaPass123!")
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}

    # Enroll requires password
    assert client.post("/api/v1/auth/mfa/enroll", headers=headers, json={"password": "wrong"}).status_code == 401
    r_enr = client.post("/api/v1/auth/mfa/enroll", headers=headers, json={"password": "MfaPass123!"})
    assert r_enr.status_code == 200
    secret = r_enr.json()["secret"]

    # Confirm returns 8 single-use recovery codes and hides secret thereafter
    step = int(time.time() // 30)
    code = _totp_at_step(secret, step)
    r_conf = client.post("/api/v1/auth/mfa/confirm", headers=headers, json={"code": code})
    assert r_conf.status_code == 200
    codes = r_conf.json()["recovery_codes"]
    assert len(codes) == 8
    st = client.get("/api/v1/auth/mfa/status", headers=headers).json()
    assert st["mfa_enabled"] is True and st["recovery_codes_remaining"] == 8 and "secret" not in st

    # Login now requires MFA challenge; challenge token CANNOT call /auth/me
    r_login = client.post("/api/v1/auth/login", json={"email": "mfa@example.com", "password": "MfaPass123!"})
    assert r_login.status_code == 200 and r_login.json()["mfa_required"] is True
    challenge = r_login.json()["mfa_challenge_token"]
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {challenge}"}).status_code == 401

    # Replay of same TOTP step used during confirm MUST be rejected
    assert client.post("/api/v1/auth/mfa/verify", json={"mfa_challenge_token": challenge, "code": code}).status_code == 401

    # Recovery code works once, then rejected on reuse
    r_rec = client.post("/api/v1/auth/mfa/verify", json={"mfa_challenge_token": challenge, "code": codes[0]})
    assert r_rec.status_code == 200 and r_rec.json()["access_token"]
    mfa_headers = {"Authorization": f"Bearer {r_rec.json()['access_token']}"}
    r_login2 = client.post("/api/v1/auth/login", json={"email": "mfa@example.com", "password": "MfaPass123!"})
    ch2 = r_login2.json()["mfa_challenge_token"]
    assert client.post("/api/v1/auth/mfa/verify", json={"mfa_challenge_token": ch2, "code": codes[0]}).status_code == 401

    # Regenerate recovery codes requires password + valid newer TOTP step and invalidates old codes
    newer_code = _totp_at_step(secret, step + 1)
    assert client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        headers=mfa_headers,
        json={"password": "wrong", "code": newer_code},
    ).status_code == 401
    r_regen = client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        headers=mfa_headers,
        json={"password": "MfaPass123!", "code": newer_code},
    )
    assert r_regen.status_code == 200
    new_codes = r_regen.json()["recovery_codes"]
    assert len(new_codes) == 8 and set(new_codes).isdisjoint(set(codes))
    # Old code codes[1] MUST now be rejected
    assert client.post("/api/v1/auth/mfa/verify", json={"mfa_challenge_token": ch2, "code": codes[1]}).status_code == 401

    # Disable requires password + valid code and rotates session
    r_dis_bad = client.post("/api/v1/auth/mfa/disable", headers=mfa_headers, json={"password": "wrong", "code": new_codes[0]})
    assert r_dis_bad.status_code == 401
    r_dis = client.post("/api/v1/auth/mfa/disable", headers=mfa_headers, json={"password": "MfaPass123!", "code": new_codes[0]})
    assert r_dis.status_code == 200 and r_dis.json()["user"]["mfa_enabled"] is False
    # Old access token revoked on MFA disable
    assert client.get("/api/v1/auth/me", headers=mfa_headers).status_code == 401


def test_ent_m03_per_org_workspace_isolation_and_git_clone_hardening(tmp_path):
    base = Path(os.environ["SEMGREP_ALLOWED_BASE_DIR"])
    org1_repo = base / "org_1" / "app"
    org10_repo = base / "org_10" / "secret-app"
    org2_repo = base / "org_2" / "other"
    org1_repo.mkdir(parents=True, exist_ok=True)
    org10_repo.mkdir(parents=True, exist_ok=True)
    org2_repo.mkdir(parents=True, exist_ok=True)

    # Valid path inside own org succeeds
    assert resolve_safe_repo_path(str(org1_repo), organization_id=1) == Path(os.path.realpath(org1_repo))

    # Cross-tenant path and sibling prefix attack (org_1 vs org_10) MUST FAIL
    with pytest.raises(ValueError):
        resolve_safe_repo_path(str(org2_repo), organization_id=1)
    with pytest.raises(ValueError):
        resolve_safe_repo_path(str(org10_repo), organization_id=1)
    with pytest.raises(ValueError):
        resolve_safe_repo_path(str(org1_repo / ".." / ".." / "org_2" / "other"), organization_id=1)

    # API rejects cross-tenant local_path during repository registration
    r_a = _register_org("WS Org A", "wsa@example.com")
    r_b = _register_org("WS Org B", "wsb@example.com")
    org_a_id = r_a.json()["user"]["organization_id"]
    org_b_dir = base / f"org_{r_b.json()['user']['organization_id']}" / "private"
    org_b_dir.mkdir(parents=True, exist_ok=True)
    r_cross = client.post(
        "/api/v1/repositories",
        headers={"Authorization": f"Bearer {r_a.json()['access_token']}"},
        json={
            "name": "steal-b",
            "github_url": "https://github.com/org-a/steal-b",
            "local_path": str(org_b_dir),
            "is_authorized": True,
        },
    )
    assert r_cross.status_code == 400 and org_a_id != r_b.json()["user"]["organization_id"]

    # Hardened git clone: reject file:// URL, embedded creds, and verify safe flags
    with pytest.raises(ValueError):
        clone_repo_temporarily("file:///etc/passwd", organization_id=1)
    with pytest.raises(ValueError):
        clone_repo_temporarily("https://user:pass@github.com/org/repo", organization_id=1)
    with pytest.raises(ValueError):
        clone_repo_temporarily("https://github.com/org/repo", branch="--upload-pack=evil", organization_id=1)

    captured = {}

    def _fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env", {})
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with patch("app.services.sast_service.shutil.which", return_value="/usr/bin/git"), patch(
        "app.services.sast_service.subprocess.run", side_effect=_fake_run
    ):
        temp_dir = clone_repo_temporarily("https://github.com/org/safe-repo", branch="main", organization_id=1)
        try:
            cmd = captured["cmd"]
            assert "protocol.file.allow=never" in cmd
            assert "core.symlinks=false" in cmd
            assert "core.hooksPath=/dev/null" in cmd
            assert "--no-recurse-submodules" in cmd
            assert "SECRET_KEY" not in captured["env"]
            assert "MFA_ENCRYPTION_KEY" not in captured["env"]
            assert captured["env"].get("GIT_TERMINAL_PROMPT") == "0"
        finally:
            import shutil
            shutil.rmtree(temp_dir, ignore_errors=True)


def test_legacy_sqlite_migration_and_production_config_guards(tmp_path):
    # Create a legacy pre-v2 SQLite database missing new MFA/lockout columns
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, full_name VARCHAR(120), email VARCHAR(255) UNIQUE, password_hash VARCHAR(255), role VARCHAR(30), is_active BOOLEAN, created_at DATETIME)")
    conn.execute("INSERT INTO users VALUES (1, 'Legacy Admin', 'legacy@example.com', 'hash', 'admin', 1, '2026-01-01 00:00:00')")
    conn.commit()
    conn.close()

    # Run our additive migration helper against the legacy DB
    from sqlalchemy import create_engine, inspect
    from app.core.database import _ensure_column

    eng = create_engine(f"sqlite:///{legacy_db}")
    with eng.begin() as c:
        for col, ddl in [
            ("organization_id", "INTEGER"),
            ("token_version", "INTEGER NOT NULL DEFAULT 1"),
            ("failed_login_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("locked_until", "DATETIME"),
            ("mfa_enabled", "BOOLEAN NOT NULL DEFAULT 0"),
            ("mfa_secret_encrypted", "TEXT"),
            ("mfa_pending_secret_encrypted", "TEXT"),
            ("mfa_last_used_step", "INTEGER"),
            ("mfa_failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("mfa_locked_until", "DATETIME"),
            ("mfa_recovery_codes_hashes", "JSON NOT NULL DEFAULT '[]'"),
        ]:
            _ensure_column(c, "users", col, ddl)
    cols = {c["name"] for c in inspect(eng).get_columns("users")}
    assert {"mfa_enabled", "mfa_secret_encrypted", "locked_until", "failed_login_attempts"}.issubset(cols)
    # Existing row preserved intact
    conn = sqlite3.connect(legacy_db)
    row = conn.execute("SELECT email, mfa_enabled, failed_login_attempts FROM users WHERE id=1").fetchone()
    conn.close()
    assert row == ("legacy@example.com", 0, 0)

    # Production config rejects weak/shared MFA key and insecure cookie
    s_weak_mfa = Settings(
        _env_file=None,
        APP_ENV="production",
        SECRET_KEY="a" * 32,
        MFA_ENCRYPTION_KEY="dev-only-weak-key",
        GITHUB_WEBHOOK_SECRET="b" * 32,
        COOKIE_SECURE=True,
    )
    with pytest.raises(RuntimeError):
        s_weak_mfa.validate_production_secrets()

    s_same_key = Settings(
        _env_file=None,
        APP_ENV="production",
        SECRET_KEY="a" * 32,
        MFA_ENCRYPTION_KEY="a" * 32,
        GITHUB_WEBHOOK_SECRET="b" * 32,
        COOKIE_SECURE=True,
    )
    with pytest.raises(RuntimeError):
        s_same_key.validate_production_secrets()

    s_insecure_cookie = Settings(
        _env_file=None,
        APP_ENV="production",
        SECRET_KEY="a" * 32,
        MFA_ENCRYPTION_KEY="c" * 32,
        GITHUB_WEBHOOK_SECRET="b" * 32,
        COOKIE_SECURE=False,
    )
    with pytest.raises(RuntimeError):
        s_insecure_cookie.validate_production_secrets()
