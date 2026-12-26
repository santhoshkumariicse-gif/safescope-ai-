# SafeScope AI Enterprise v2.0 — Batch 1 Security Acceptance Report

**Date:** 2026-12-26  
**Baseline HEAD:** `cf187b749d2582b5ae5f88293b7d719bfd911228`  
**Recovery Tag:** `pre-v2-enterprise-cf187b7`  
**Git Actions:** Uncommitted / unpushed (awaiting explicit approval).  
**Unrelated Workspace (`D:\SentinelIQ`):** Untouched.  
**Docker Runtime Status:** Docker Desktop daemon was offline (`dockerDesktopLinuxEngine` unavailable), so live PostgreSQL/Redis/container verification is **NOT TESTED** in this pass.

---

## 1. Per-Issue Remediation Ledger

### A. `ENT-C01` — Registration & Organization Isolation
- **Original Vulnerability:** `POST /api/v1/auth/register` silently joined any uninvited public registrant without `organization_name` into `"Default Organization"` as `analyst`.
- **Root Cause:** Fallback branch in `auth.py` assigned existing `"default"` organization whenever `organization_name` was omitted (`Register.jsx` also omitted the field).
- **Changed Files:** `backend/app/api/auth.py`, `backend/app/api/users.py`, `backend/app/models/models.py`, `backend/app/schemas/schemas.py`, `frontend/src/pages/Register.jsx`.
- **Security Control Implemented:**
  - Removed public auto-join to `"Default Organization"` (allowed solely for initial single-user bootstrap when `users == 0`).
  - Added `OrganizationInvite` table storing only SHA-256 `token_hash` (single-use atomic claim, email-bound via `hmac.compare_digest`, expiration check, role-bound).
  - Added admin endpoints `POST /api/v1/users/invites` and `GET /api/v1/users/invites`.
  - Set `extra="forbid"` on `RegisterRequest` to reject forged `organization_id` fields.
  - Creating an org with a duplicate name always creates a **new** isolated slug (never joins the existing org).
  - Updated `Register.jsx` with `New Organization` / `Have Invite Token` toggle and accessible `id`/`htmlFor`/`autoComplete` attributes.
- **Test Performed:** `test_ent_c01_registration_blocks_default_org_autojoin_and_validates_invites` + updated `test_auth_rbac_and_repositories`.
- **Actual Result:** **PASS** (missing org/invite → `400`, forged `organization_id` → `422`, wrong-email/reused invite → `403`, valid invite → assigned correct org & role).
- **Remaining Limitations:** No email delivery service integrated yet (admin shares one-time `invite_token` out of band).

### B. Fail-Closed JWT Security
- **Original Vulnerability:** Missing `tv` claim defaulted to `1`; `org` claim was never verified against `user.organization_id`; no `typ` or `jti` enforcement.
- **Root Cause:** Permissive `payload.get("tv", 1)` and missing claim requirements in `decode_access_token()` / `get_current_user()`.
- **Changed Files:** `backend/app/core/security.py`, `backend/app/core/deps.py`, `backend/app/core/config.py`.
- **Security Control Implemented:**
  - Pinned algorithm allowlist (`{"HS256"}`).
  - Required claims via PyJWT `options={"require": ["sub", "exp", "iat", "tv", "org", "typ", "jti"]}`.
  - Strict integer check on `tv` and `org`, `typ == "access"`, cross-check against DB `user.token_version` and `user.organization_id`, and disabled-user rejection.
  - Default `ACCESS_TOKEN_EXPIRE_MINUTES` reduced `60` → `15`.
- **Test Performed:** `test_jwt_fail_closed_claims_algorithms_and_ttl` (missing `tv`, missing `org`, forged `org`, `typ="mfa_challenge"`, expired, `alg="none"`, disabled user, 900s TTL).
- **Actual Result:** **PASS** (all invalid cases rejected with `401`).
- **Remaining Limitations:** Local host `.env` and `backend/.env` still explicitly contain `ACCESS_TOKEN_EXPIRE_MINUTES=60`, which overrides the Python default until updated manually (test sets env var explicitly).

### C. Access & Refresh Token Rotation + Reuse Detection
- **Original Vulnerability:** 60-minute bearer tokens stored in `localStorage` with no refresh rotation or reuse detection.
- **Root Cause:** Single long-lived JWT auth model.
- **Changed Files:** `backend/app/models/models.py` (`RefreshToken`), `backend/app/api/auth.py`, `backend/app/core/security.py`, `backend/app/main.py`, `frontend/src/api/client.js`, `frontend/src/context/AuthContext.jsx`.
- **Security Control Implemented:**
  - Cryptographically random 48-byte refresh tokens stored **only as SHA-256 hashes** in `refresh_tokens`.
  - Delivered via `HttpOnly`, `SameSite=lax`, `Secure` (prod / `COOKIE_SECURE=true`), `Path=/api/v1/auth` cookie.
  - Double-submit `safescope_csrf` cookie + `X-CSRF-Token` header verified with `hmac.compare_digest` (and `X-CSRF-Token` added to CORS `allow_headers`).
  - Atomic conditional `UPDATE ... WHERE revoked_at IS NULL` prevents concurrent double-rotation.
  - Reuse of any revoked token immediately revokes the entire `family_id` and records `refresh_reuse_detected` audit log.
  - Logout & password change revoke both `token_version` and all active refresh tokens.
  - React stores access token strictly in JS memory (never `localStorage`) and performs single-flight `/auth/refresh` on `401`/page load.
- **Test Performed:** `test_refresh_token_rotation_csrf_and_reuse_family_revocation`.
- **Actual Result:** **PASS** (`HttpOnly` verified, DB hash verified, missing CSRF → `403`, rotation verified, replay revokes entire family → `401`).
- **Remaining Limitations:** Multi-threaded real PostgreSQL concurrent-refresh stress test not executed while Docker Desktop is stopped (atomic SQL `UPDATE ... WHERE revoked_at IS NULL` is implemented).

### D. Login Abuse Prevention
- **Original Vulnerability:** No persistent account-based lockout; only per-IP in-memory rate limit.
- **Root Cause:** Missing failed-attempt fields on `User`.
- **Changed Files:** `backend/app/models/models.py`, `backend/app/core/database.py`, `backend/app/api/auth.py`, `backend/app/core/config.py`.
- **Security Control Implemented:**
  - Persistent `failed_login_attempts` and `locked_until` columns on `User`.
  - Temporary cooldown (`LOGIN_MAX_FAILED_ATTEMPTS=5` → `LOGIN_LOCKOUT_MINUTES=15`, auto-expires — never permanently locks out accounts).
  - Uniform generic `401` `"Invalid email or password."` for unknown, wrong-password, locked, and disabled accounts (prevents enumeration).
  - Rate limits on login, register, refresh, MFA enroll/confirm/verify.
- **Test Performed:** `test_login_temporary_lockout_without_enumeration`.
- **Actual Result:** **PASS** (uniform `401` responses, locked account blocks correct password temporarily, clean recovery after cooldown expiry).
- **Remaining Limitations:** IP rate limiter remains in-memory single-replica until Phase 8 (Redis-backed limiter).

### E. Optional TOTP MFA
- **Original Vulnerability:** No MFA support.
- **Root Cause:** Not previously implemented.
- **Changed Files:** `backend/app/services/mfa_service.py` (new), `backend/app/api/auth.py`, `backend/app/models/models.py`, `backend/app/schemas/schemas.py`, `frontend/src/pages/Login.jsx`, `frontend/src/pages/Settings.jsx`.
- **Security Control Implemented:**
  - Optional RFC 6238 TOTP (6 digits, 30s period, ±1 window) with stdlib HMAC-SHA1.
  - At-rest secret encryption using dedicated `MFA_ENCRYPTION_KEY` (validated distinct from `SECRET_KEY` in production) with domain-separated HKDF-HMAC-SHA256 subkeys, 16-byte nonce, SHA-256 CTR stream, and Encrypt-then-MAC (HMAC-SHA256).
  - Short-lived `mfa_challenge` JWT (5 min, `typ="mfa_challenge"`) cannot access regular API endpoints.
  - Replay protection (`mfa_last_used_step`), MFA failed-attempt lockout, 8 single-use recovery codes stored only as SHA-256 hashes, password reauthentication required to enroll/disable/regenerate codes, session revocation on disable.
  - Secret never returned by `/auth/mfa/status` or after initial `/enroll`.
- **Test Performed:** `test_totp_mfa_enrollment_encryption_replay_recovery_and_disable`.
- **Actual Result:** **PASS** (ciphertext tamper detection, challenge token blocked on `/auth/me`, TOTP replay rejected, single-use recovery code consumed once, disable revokes old JWT).
- **Remaining Limitations:** Uses stdlib Encrypt-then-MAC because `cryptography` is not installed offline; recommend migrating to `cryptography.fernet`/`AESGCM` once added to `requirements.txt` in an online CI build. Recovery-code regeneration UI button is not yet added in `Settings.jsx` (API endpoint IS implemented & ready).

### F. Scanner Workspace Isolation — `ENT-M03`
- **Original Vulnerability:** `resolve_safe_repo_path()` checked shared `SEMGREP_ALLOWED_BASE_DIR` only (cross-tenant `local_path` risk); `git clone` lacked `protocol.file.allow=never`, `core.symlinks=false`, `core.hooksPath=/dev/null`, and `--no-recurse-submodules`.
- **Root Cause:** Missing per-org workspace root & Git hardening flags.
- **Changed Files:** `backend/app/services/sast_service.py`, `backend/app/api/repositories.py`, `backend/app/services/event_manager.py`.
- **Security Control Implemented:**
  - `get_org_workspace_dir(org_id)` isolates repos inside `SEMGREP_ALLOWED_BASE_DIR/org_<id>`.
  - Canonical `os.path.realpath()` + `Path.relative_to()` check (never string prefix matching — blocks `org_1` vs `org_10`).
  - Rejects symlink root and walks tree (`followlinks=False`) rejecting any symlink target escaping org root.
  - `repositories.py` validates `local_path` on creation; `event_manager.py` verifies `repo.organization_id == org_id` before scanning.
  - `normalize_semgrep_output()` snippet reader enforces org-root containment and rejects symlinks.
  - `clone_repo_temporarily()` passes `-c protocol.file.allow=never`, `-c core.symlinks=false`, `-c core.hooksPath=/dev/null`, `--no-recurse-submodules`, validates branch regex, rejects `file://` & embedded creds, uses minimal allowlisted env (`GIT_TERMINAL_PROMPT=0`), cleans up temp dir in `finally`.
- **Test Performed:** `test_ent_m03_per_org_workspace_isolation_and_git_clone_hardening`.
- **Actual Result:** **PASS** (cross-tenant path, `org_1` vs `org_10`, traversal, API cross-tenant `local_path` `400`, `file://`/creds/flag-injection rejected, git hardening flags & minimal env verified).
- **Remaining Limitations:** Live OS symlink creation test was not executed on Windows (requires Developer Mode/Admin symlink privilege); `_assert_no_symlink_escape` should be tested with a real symlink in Linux CI/Docker.

---

## 2. Verification Summary
1. **Git diff review:** `18` modified files (`+1453 / -153`), `2` new code/test files (`mfa_service.py`, `test_batch1_security.py`), `4` Phase 1 docs + this report. Zero secrets modified or logged. `Reports.jsx` untouched (no authz dependency required).
2. **Research-file SHA-256 verification (unchanged):**
   - `ml/datasets/verified_findings.csv`: `1152FF27AE8E367639DA733D9E1920EFBED3FA4537489C1535E68220875EB00F`
   - `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json`: `FD201FEB3EE5CF66C96CE040EFE8F657183282DB674467B90216D797F24CEF17`
3. **Database migration status:** Tested cleanly against a legacy pre-v2 SQLite schema (`test_legacy_sqlite_migration_and_production_config_guards`: `11` additive columns added, existing user row preserved intact). **Live PostgreSQL migration NOT YET RUN** (Docker Desktop stopped).
4. **Existing backend tests (`tests/test_safescope.py`):** **`17 passed, 18 warnings, 0 failed`** (`29.23s`).
5. **New Batch 1 security tests (`tests/test_batch1_security.py`):** **`7 passed, 1 warning, 0 failed`** (`6.57s`).
6. **Frontend production build (`npm.cmd run build`):** **`2100 modules transformed`, `0` errors** (`5.40s`, `dist/assets/index-DFE4fdPC.js` `764.85 kB`, gzip `219.71 kB`).
7. **Unresolved / Action Items Before Next Phase:**
   - Start Docker Desktop to apply and verify the v2 migration on live PostgreSQL 16 and test concurrent refresh against Postgres.
   - Update local `.env` / `backend/.env` manually to set `ACCESS_TOKEN_EXPIRE_MINUTES=15` and a strong distinct `MFA_ENCRYPTION_KEY`.
   - Proceed to Batch 2 (Phase 3 Alembic/FKs/unique/RLS + Phase 4 API hardening/CSP/error handler + Phase 6 webhook routing & DNS TXT / `.well-known` ownership verification) when approved.
