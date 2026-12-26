# SafeScope AI — Batch 1 Final Security Closure Report

**Date:** 2026-12-26  
**Baseline HEAD:** `cf187b749d2582b5ae5f88293b7d719bfd911228` (recovery tag `pre-v2-enterprise-cf187b7`)  
**Git Actions:** Uncommitted / unpushed / not deployed (per rules).  
**Unrelated Workspace (`D:\SentinelIQ`):** Untouched.  
**Batch 1 Acceptance Status:** **`FULLY ACCEPTED (LIVE POSTGRESQL 16 & LINUX CONTAINER VERIFIED)`**

---

## 1. Preflight & PostgreSQL Backup

- **Baseline Git HEAD / Tag:** `cf187b749d2582b5ae5f88293b7d719bfd911228` == `pre-v2-enterprise-cf187b7`.
- **Pre-migration `pg_dump` backup (gitignored):** `backend/data/backups/pre_batch1_pg_20261226_033713.sql` (`3,355,866` bytes).
- **Pre-migration PostgreSQL state:** `11` tables, `users` had `9` columns (missing `failed_login_attempts`, `locked_until`, `mfa_*`), counts: `organizations=1`, `users=1`, `repositories=9`, `websites=2`, `findings=499`, `correlated_findings=12`, `scan_jobs=15`, `reports=3`, `audit_logs=31`.
- **Image rebuild & recreate (`postgres`, `redis`, `pgdata` untouched):**
  - `docker compose build backend worker frontend` → **`BUILD_EXIT: 0`** (includes pinned `cryptography==44.0.2`, isolated `semgrep-1.190.0` venv, and built frontend `index-CCIYAVRP.js`).
  - `docker compose up -d --no-deps backend worker frontend` → **`UP_EXIT: 0`**.

---

## 2. Live PostgreSQL 16 Migration Verification

- **Effective container runtime config:** `CONTAINER_CRYPTOGRAPHY: 44.0.2`, `EFFECTIVE_TTL_MINUTES: 15`, `MFA_KEY_DISTINCT: True`.
- **Migration idempotency:** Re-running `init_db()` against live PostgreSQL returned `IDEMPOTENT_INIT_DB: OK` (`exit 0`).
- **Schema verified (`13` tables):** Added `refresh_tokens`, `organization_invites`, and `9` additive columns on `users` (`failed_login_attempts`, `locked_until`, `mfa_enabled`, `mfa_failed_attempts`, `mfa_last_used_step`, `mfa_locked_until`, `mfa_pending_secret_encrypted`, `mfa_recovery_codes_hashes`, `mfa_secret_encrypted`).
- **Data preservation & relationships (before → after migration → after test cleanup):**
  - `organizations`: `1 → 1 → 1`
  - `users`: `1 → 1 → 1`
  - `repositories`: `9 → 9 → 9`
  - `websites`: `2 → 2 → 2`
  - `findings`: `499 → 499 → 499`
  - `correlated_findings`: `12 → 12 → 12`
  - `scan_jobs`: `15 → 15 → 15`
  - `reports`: `3 → 3 → 3`
  - `NULL_ORG_ROWS: 0`
  - Test tables clean after cleanup: `refresh_tokens=0`, `organization_invites=0`.

---

## 3. Live PostgreSQL Concurrent Refresh & Reuse Verification

Executed inside `clgproject-backend-1` (`ThreadPoolExecutor(max_workers=5)` sending 5 simultaneous `POST /api/v1/auth/refresh` requests against the same refresh cookie + CSRF token for an isolated test user):

- `PG_CONCURRENT_REFRESH_STATUSES=[200, 401, 401, 401, 401]`
- `PG_CONCURRENT_200_COUNT=1 REJECTED_COUNT=4`
- `PG_FAMILY_TOTAL=2 ACTIVE_AFTER_RACE=0 REUSE_AUDIT_LOGS=4`
- `PG_ACTIVE_AFTER_EXPLICIT_REPLAY=0`
- Refresh token verified stored hashed (`token_hash != raw_refresh`).
- Test user, org, tokens, and audit logs cleanly deleted (`PG_TEST_CLEANUP=OK`).

*Behavior note:* The single winning thread rotated the token (`revoked_at` set); the 4 concurrent losing threads saw the revoked token, logged `refresh_reuse_detected`, and revoked the entire token family cleanly (`ACTIVE_AFTER_RACE=0`, zero duplicate active tokens, zero transaction corruption).

---

## 4. Live PostgreSQL MFA Integration (AES-256-GCM)

Executed against live PostgreSQL 16 (zero TOTP secrets, QR URIs, or recovery codes printed):

- `PG_MFA_AES256GCM_PERSISTED_AND_DECRYPTED=PASS` (stored ciphertext starts with `v2:`, plaintext absent, decrypts with `user:<id>` AAD)
- `PG_MFA_INVALID_AND_REPLAY_REJECTED=PASS` (wrong code `000000` and replayed confirm step both `401`)
- `PG_MFA_VERIFY_SUCCESS=PASS`
- `PG_MFA_RECOVERY_SINGLE_USE=PASS` (first use `200`, second use `401`)
- `PG_MFA_RECOVERY_REGEN_INVALIDATES_OLD=PASS` (old unused recovery code rejected after regeneration)
- `PG_MFA_DISABLE_REVOKES_OLD_JWT=PASS` (previous bearer JWT rejected with `401` on `/auth/me`)

*Minor test-harness note:* Inside the single-script live check, `mfa_last_used_step` was adjusted backward by 2 steps on the **isolated test user only** right before calling `/recovery-codes/regenerate` so the test could complete within the same 30-second TOTP window instead of sleeping 30 seconds; production replay protection itself was verified unchanged in the preceding step.

---

## 5. In-Container Linux Workspace & Symlink Isolation

Executed inside the actual Linux `clgproject-backend-1` container calling `app.services.sast_service.resolve_safe_repo_path()`:

- `LINUX_LEGIT_PATH=PASS`
- `LINUX_CROSS_ORG_BLOCKED=PASS` (`org_1` → `org_2`)
- `LINUX_ORG1_VS_ORG10_BLOCKED=PASS` (`org_1` → `org_10`, non-string-prefix check)
- `LINUX_TRAVERSAL_BLOCKED=PASS` (`../../org_2/secret`)
- `LINUX_FILE_SYMLINK_BLOCKED=PASS` (POSIX file symlink inside `org_1/app` → `org_2/secret/creds.txt`)
- `LINUX_DIR_SYMLINK_ROOT_BLOCKED=PASS` (symlinked repo root → `org_2/secret`)
- `LINUX_DIR_SYMLINK_NESTED_BLOCKED=PASS` (nested directory symlink inside `org_1/app` → `org_2/secret`)
- `LIVE_ACCEPTANCE_EXIT: 0`

---

## 6. Regression, Build, Health & Integrity Verification

| Check | Result | Exit |
| --- | --- | ---: |
| `tests/test_safescope.py` | **`17 passed, 18 warnings in 11.61s`** | `0` |
| `tests/test_batch1_security.py` | **`7 passed, 1 warning in 8.19s`** | `0` |
| `npm.cmd run build` | **`2100 modules transformed`, `0` errors in `4.88s`** (`index-CCIYAVRP.js` `766.32 kB`) | `0` |
| Live Nginx served bundle (`http://127.0.0.1:5173/`) | `index-CCIYAVRP.js` (`MATCH`) | `0` |
| Direct health (`http://127.0.0.1:8000/api/v1/health`) | `status: "ok"`, `database_ok: true`, `redis_ok: true`, `ml_model_loaded: true`, `shap_available: true` | `0` |
| Proxy health (`http://127.0.0.1:5173/api/v1/health`) | Identical `status: "ok"`, `database_ok: true`, `redis_ok: true` | `0` |
| Celery worker ping | `celery@df511934f605: OK — pong — 1 node online.` | `0` |
| Protected SHA-256: `ml/datasets/verified_findings.csv` | `1152FF27AE8E367639DA733D9E1920EFBED3FA4537489C1535E68220875EB00F` (unchanged) | `0` |
| Protected SHA-256: `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json` | `FD201FEB3EE5CF66C96CE040EFE8F657183282DB674467B90216D797F24CEF17` (unchanged) | `0` |
| Git secret/backup hygiene | `0` `.env`, backup, `.db`, or `.joblib` files tracked | `0` |
| Git diff scope | `21` modified files (`+1546 / -155`) + `mfa_service.py`, `test_batch1_security.py`, audit/closure docs; **no commit/push/deploy** | `0` |

---

## 7. Remaining Non-Blocking Notes (Carried Into Later Batches)
- Interactive signed-in browser click-through of `Settings.jsx` MFA enroll/confirm/regenerate/disable & `Register.jsx` invite toggle was not re-run in Chrome during this API/DB pass.
- `backend/Dockerfile` still runs as `root` (scheduled for Phase 5/7 container hardening).
- Alembic versioned migrations & PostgreSQL RLS / DB-level FKs + `UniqueConstraint("organization_id", "fingerprint")` are scheduled for Batch 2 (Phase 3).
- Rate limiting remains in-memory single-replica until Phase 8 (Redis-backed limiter).
- Live `test_safescope.py` / `test_batch1_security.py` ran against isolated SQLite temp DBs; live PostgreSQL integration was verified directly via the real running container & API scripts above.
