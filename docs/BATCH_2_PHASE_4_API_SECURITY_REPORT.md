# SafeScope AI — Batch 2, Phase 4 Enterprise API & Web Application Security Report

**Date:** 2026-12-26  
**Repository:** `D:\clg project` (branch `main`, baseline `cf187b749d2582b5ae5f88293b7d719bfd911228`, tag `pre-v2-enterprise-cf187b7`)  
**Phase 3 Prerequisite:** Verified `ACCEPTED` in `BATCH_2_PHASE_3_RUNTIME_ROLE_ACCEPTANCE_REPORT.md`; live `backend` and `worker` confirmed running as `safescope_app`.  
**Git Actions:** Uncommitted / unpushed / not deployed (per rules).  
**Unrelated Workspace (`D:\SentinelIQ`):** Untouched.  
**Scope Boundary:** Phase 4 only (Phase 6 not started).  
**Phase 4 Acceptance Status:** **`FULLY ACCEPTED`**

---

## 1. Phase-by-Phase Implementation & Evidence

### 4A. Production OpenAPI & Documentation Security
- **Change:** Added `create_app()` factory in `backend/app/main.py` and `docs_enabled` property in `backend/app/core/config.py` (`ENABLE_API_DOCS` defaults to `True` in dev/test, **`False`** in `production`). Sets `docs_url`, `redoc_url`, `openapi_url` to `None` in production.
- **Test (`test_phase4a_docs_enabled_in_dev_and_disabled_in_prod`):**
  - Development: `/docs` → `200`, `/redoc` → `200`, `/openapi.json` → `200`.
  - Production: `/docs` → `404`, `/redoc` → `404`, `/openapi.json` → `404`.
- **Result:** **PASS**.

### 4B. Request Size & Content-Type Enforcement (Nginx + FastAPI)
- **Change:**
  - Pure ASGI `RequestBodyLimitMiddleware` in `backend/app/main.py` (outermost middleware!) enforcing `MAX_REQUEST_BODY_BYTES=2 MiB` (`MAX_WEBHOOK_BODY_BYTES=5 MiB` for `/api/v1/webhooks/github`) on **both** `Content-Length` headers and **streaming chunked bodies** before FastAPI parses JSON.
  - Content-Type allowlist (`application/json`, `multipart/form-data`) on mutating requests carrying a body (`415 Unsupported Media Type`).
  - Matching Nginx layer in `frontend/nginx.conf`: `client_max_body_size 5m;`, `client_body_timeout 15s;`, `proxy_connect_timeout 10s;`, `proxy_send_timeout 30s;`, `proxy_read_timeout 120s;`.
- **Tests:**
  - Unit (`test_phase4b_request_size_content_type_and_webhook_limits`): below-limit `!= 413`, exact 256B `!= 413`, 257B → **`413`**, chunked >256B → **`413`**, form-urlencoded → **`415`**, webhook >512B → **`413`**.
  - Live Docker: `POST http://127.0.0.1:8000/api/v1/auth/login` (>2 MiB) → **`STATUS=413`**; `POST http://127.0.0.1:5173/api/v1/webhooks/github` (>5 MiB) → **`STATUS=413`**.
- **Result:** **PASS**.

### 4C. Global Sanitized Error Handling
- **Change:** Registered handlers in `backend/app/main.py` for `HTTPException`, `RequestValidationError`, `SQLAlchemyError`, and generic `Exception`, all returning uniform JSON: `{"detail": "...", "error_code": "...", "request_id": "..."}` with `redact_secrets()` applied and zero stack traces/SQL/secrets leaked.
- **Test (`test_phase4c_4d_global_error_sanitization_request_id_and_redaction`):**
  - Validation error → `422`, `error_code: "validation_error"`, `request_id` matches `X-Request-ID` header identically.
  - Unhandled `RuntimeError("SECRET_SQL_PASSWORD_LEAK_CHECK")` → `500`, `detail: "Internal server error."`, `error_code: "internal_error"`, zero leak of secret or traceback.
- **Result:** **PASS**.

### 4D. Request Correlation & Structured JSON Logging
- **Change:**
  - Added `backend/app/core/request_context.py` (`ContextVar`, regex validation `^[A-Za-z0-9._-]{8,64}$`, UUID fallback).
  - Rewrote `backend/app/core/logging_config.py` with `StructuredJsonFormatter` and `SecretRedactingFilter` (redacts `Bearer`, `ssinv_`, `apikey=`, PostgreSQL URL passwords, `password`, `refresh_token`, `mfa_secret`, `recovery_code`, `secret_key`, `mfa_encryption_key`, etc.).
  - Propagated `request_id` from `RequestBodyLimitMiddleware` via `scope["state"]["request_id"]` and into Celery tasks (`run_sast_job_task`, `run_dast_job_task`).
- **Live Verification:**
  - Valid header `X-Request-ID: live-trace-00112233` → echoed `ECHOED_VALID_RID=live-trace-00112233`.
  - Malformed header `X-Request-ID: bad<id>` → replaced `REPLACED_BAD_RID=4b978cd658b94c64a9bfeea5932fa06f`.
  - Secret redaction unit test passed (`SuperSecret123`, JWT, `ssinv_xyz999`, `dbpass` all redacted).
- **Result:** **PASS**.

### 4E. Security Headers & CSP (Zero Duplicates)
- **Change:**
  - Scoped Nginx security headers strictly to `location /` (static SPA), eliminating duplicate headers on `/api/`.
  - Static SPA CSP (no `'unsafe-eval'`, no `*` wildcard, allows Google Fonts used in `frontend/index.html` + `blob:`/`data:` for PDF/images):
    `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'`
  - API JSON CSP: `default-src 'none'; frame-ancestors 'none'; base-uri 'none'` (skipped on dev `/docs`/`/redoc`).
  - HSTS emitted **only** when `APP_ENV=production` **and** `ENABLE_HSTS=true` (absent on local HTTP dev).
- **Live Verification:**
  - `SPA_XCTO=nosniff | SPA_XFO=DENY` (single values)
  - `PROXY_API_XCTO=nosniff | PROXY_API_XFO=DENY` (single values, no duplication!)
  - `PROXY_API_CSP=default-src 'none'; frame-ancestors 'none'; base-uri 'none'`
  - `PROXY_API_HSTS=` (empty on local HTTP dev)
- **Result:** **PASS**.

### 4F. Redis-Backed Distributed, Org- & Account-Aware Rate Limiting
- **Change:** Upgraded `backend/app/core/rate_limit.py` to atomic Redis sliding-window pipeline (`ZREMRANGEBYSCORE`, `ZCARD`, `ZADD`, `EXPIRE` bounded TTL), trusted-proxy IP extraction (`TRUSTED_PROXIES`), org-aware (`org:<id>`) & hashed account-aware (`acct:<sha256>`) keys, `Retry-After` headers on `429`, and **fail-closed `503`** for sensitive auth scopes when Redis is unavailable in strict/production mode.
- **Endpoints protected:** `login`, `register`, `refresh`, `change-password`, `mfa/{enroll,confirm,verify,recovery-codes/regenerate}`, `users/invites`, `scans/{sast,dast}`, `reports/generate`, `ml/predict-all`, and `webhooks/github`.
- **Tests:**
  - Unit (`test_phase4f_rate_limiting_org_isolation_and_redis_fail_closed`): spoofed `X-Forwarded-For` ignored, 3rd hit → `429` with `Retry-After`, separate org unaffected, Redis failure on `auth_login` → `503`.
  - Live Redis 7 probe: `REDIS_RL_KEYS_CREATED: 2 TTLS: [62, 62]`, `REDIS_RL_CLEANUP: OK`.
- **Result:** **PASS**.

### 4G. Bounded List Pagination & Test-Harness Fix
- Added bounded `limit` (`default=100, ge=1, le=500`) and `offset` (`ge=0`) to `GET /repositories`, `GET /websites`, `GET /scans`, `GET /correlations`, `GET /reports`, and `GET /users`.
- Fixed the earlier `GITHUB_WEBHOOK_SECRET` cross-file pytest collision using `autouse` `monkeypatch` fixtures in `test_safescope.py` and `test_batch1_security.py` so **all 4 test suites pass cleanly in one single pytest invocation**.

---

## 2. Verification Summary

| Check | Result | Exit |
| --- | --- | ---: |
| Combined pytest (`test_safescope.py`, `test_batch1_security.py`, `test_phase3_database.py`, `test_phase4_api_security.py`) | **`30 passed, 18 warnings in 14.91s`** | `0` |
| Frontend production build (`npm.cmd run build`) | **`2100 modules transformed`, `0` errors in `3.95s`** | `0` |
| `docker compose config --quiet` | Valid | `0` |
| Live DB identity (`backend` & `worker`) | `safescope_app`, `HAS_PG_PW: False` | `0` |
| Celery worker ping | `celery@8c42d9c03cab: OK — pong — 1 node online.` | `0` |
| Live Default Org via Nginx + `safescope_app` | `findings=499`, `repos=9`, `sites=2`, `corr=12` | `0` |
| Live `413` limits (FastAPI >2 MiB & Nginx >5 MiB) | `STATUS=413`, `STATUS=413` | `0` |
| Live Redis 7 rate-limit keys & TTL | `2` keys, TTLs `[62, 62]`, cleaned up | `0` |
| `ml/datasets/verified_findings.csv` SHA-256 | `1152FF27AE8E367639DA733D9E1920EFBED3FA4537489C1535E68220875EB00F` (unchanged) | `0` |
| `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json` SHA-256 | `FD201FEB3EE5CF66C96CE040EFE8F657183282DB674467B90216D797F24CEF17` (unchanged) | `0` |
| Secret/backup Git hygiene | `0` `.env`, backup, `.db`, or `.joblib` files tracked | `0` |

---

## 3. Remaining Limitations (Non-Blocking for Phase 4)
- **Container bake-in:** Updated `backend/app` and `frontend/nginx.conf` were deployed via `docker cp` + `docker compose restart backend worker frontend` (leaving `postgres`, `redis`, and `pgdata` untouched); run `docker compose build backend worker frontend` before publishing/deploying.
- **Interactive browser CSP smoke test:** CSP directives allow Google Fonts, Tailwind/Recharts inline styles, `self` scripts/API, and `blob:` PDF downloads; an interactive signed-in Chrome click-through of Recharts graphs & PDF downloads is recommended during final Phase 11 acceptance.
- **Later phases not started:** Phase 6 (per-repo webhook routing, live DNS TXT / `.well-known` website ownership verification), Phase 5/7 (non-root container user, resource limits, TLS termination), Phase 10 (CI/CD supply chain hardening).
