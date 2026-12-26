# SafeScope AI v2.0 — Enterprise Security Audit

**Audit Date:** 2026-12-26  
**Audited Baseline Commit:** `cf187b749d2582b5ae5f88293b7d719bfd911228` (verified local == remote `origin/main`)  
**Recovery Tag:** `pre-v2-enterprise-cf187b7`  
**Total API Routes Enumerated:** `47` (`43` under `/api/v1/*`, plus `/docs`, `/redoc`, `/openapi.json`, `/docs/oauth2-redirect`)  
**Docker Daemon Status During Audit:** Not running (`dockerDesktopLinuxEngine` unavailable after restart; static code & config audit completed).  
**Protected Research Files (SHA-256 Verified Unchanged):**
- `ml/datasets/verified_findings.csv`: `1152FF27AE8E367639DA733D9E1920EFBED3FA4537489C1535E68220875EB00F`
- `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json`: `FD201FEB3EE5CF66C96CE040EFE8F657183282DB674467B90216D797F24CEF17`

---

## Executive Summary

| Severity | Count | Summary |
| --- | ---: | --- |
| **CRITICAL** | 1 | Uninvited public registration auto-joins `"Default Organization"` as `analyst` |
| **HIGH** | 6 | Auth/MFA/refresh gaps, fail-open JWT `tv`/org check, root scanner containers & unpinned Dockerfiles, exposed prod docs / unbounded webhook/payload handling, token-echo website ownership & DNS-rebinding gap, missing DB FK/unique/RLS defense-in-depth & Alembic migrations |
| **MEDIUM** | 6 | In-memory single-node rate limiter, CI/CD floating tags & missing SAST/SCA/SBOM, cross-tenant `local_path` & git hook/symlink risks, duplicate headers / missing CSP / `localStorage` JWT, unstructured logging / no request ID, DB pool & Celery dead-letter/backoff gaps |
| **LOW** | 3 | `Register.jsx`/`Reports.jsx` missing `id`/`htmlFor` & `organization_name` input, `.env.example` drift & `.dockerignore`, unbounded list endpoints |
| **Total** | **16** | Verified against actual source code at `cf187b7` (no fabricated findings) |

---

## Detailed Vulnerability Register

### `ENT-C01` — Uninvited Public Registration Joins `"Default Organization"` as `analyst` (**CRITICAL**)
- **Component:** `backend/app/api/auth.py` → `register()` (lines 48–66), `frontend/src/pages/Register.jsx`
- **Attack Scenario:** An unauthenticated external user calls `POST /api/v1/auth/register` omitting `organization_name` (which `Register.jsx` does not even collect). The API silently attaches the attacker to `"Default Organization"` (`slug="default"`) with role `analyst`.
- **Impact:** Complete breach of multi-tenant confidentiality and integrity for the default/bootstrap organization — attacker can read all repositories, websites, findings, correlations, webhook events, and reports, trigger scans, and delete repos/websites.
- **Evidence:** `auth.py` branch `else: org = db.query(Organization)...; role = "admin" if is_first_user else "analyst"`.
- **Remediation (Phase 2):** Never auto-join uninvited registrants to an existing organization. Require `organization_name` (creating a brand-new isolated org where the registrant is `admin`) OR require an explicit signed invitation token; allow joining `"Default Organization"` only during initial bootstrap (`users == 0`) or via admin `POST /api/v1/users`. Update `Register.jsx` accordingly.

---

### `ENT-H01` — Missing Refresh-Token Rotation, MFA (TOTP), and Persistent Per-Account Lockout (**HIGH**)
- **Component:** `backend/app/core/security.py`, `backend/app/api/auth.py`, `backend/app/core/config.py`
- **Attack Scenario:** Stolen bearer token remains valid for 60 minutes with no refresh rotation or reuse detection; distributed credential stuffing bypasses per-IP in-memory limits.
- **Impact:** Extended post-compromise session window and elevated account-takeover risk for privileged admins/analysts.
- **Evidence:** `ACCESS_TOKEN_EXPIRE_MINUTES = 60`, no `refresh_tokens` table, no `totp_secret` / MFA verification, no failed-login counter/lockout in `User` or Redis.
- **Remediation (Phase 2 & 8):** Shorten default access token TTL (e.g., 15 min), add opaque hashed refresh tokens with rotation & reuse-family revocation, add optional TOTP MFA (encrypted secret + recovery codes), and add persistent per-account + Redis-backed login throttling.

---

### `ENT-H02` — Fail-Open Default on Missing JWT `tv` Claim and Unchecked `org` Claim (**HIGH**)
- **Component:** `backend/app/core/deps.py` → `get_current_user()` (lines 24–38)
- **Attack Scenario:** A legacy or malformed token lacking the `"tv"` claim defaults to `token_version = 1` (`payload.get("tv", 1)`). The `"org"` claim embedded at token issuance is never cross-checked against `user.organization_id`.
- **Impact:** Violates fail-closed session verification; stale tokens created before logout revocation hardening remain accepted when `user.token_version == 1`.
- **Evidence:** `token_version = int(payload.get("tv", 1))` and absent `org` comparison.
- **Remediation (Phase 2):** Require `"tv"` and `"org"` claims explicitly; reject with `401` if missing or mismatched. Enforce `jti` / token-type (`"typ": "access"`) so refresh tokens cannot be used as access tokens.

---

### `ENT-H03` — Root Scanner Containers, Unpinned Base Images, Missing Resource & Network Isolation (**HIGH**)
- **Component:** `backend/Dockerfile`, `frontend/Dockerfile`, `docker-compose.yml`
- **Attack Scenario:** A malicious repository scanned by Semgrep or `git clone` exploits a parser/git bug inside `worker` or `backend`, gaining `root` inside a container with unrestricted outbound network, no CPU/RAM/PID limits, no `cap_drop`, and shared access to `DATABASE_URL`/`REDIS_URL`/`SECRET_KEY`.
- **Impact:** Container escape surface, internal network pivot (Postgres/Redis), DoS via fork-bomb or RAM exhaustion, non-reproducible builds.
- **Evidence:** `backend/Dockerfile` has no `USER`, unpinned `FROM python:3.12-slim`, unpinned `pip install semgrep`; `docker-compose.yml` defines no `mem_limit`, `cpus`, `pids_limit`, `cap_drop`, `security_opt`, `networks`, or `healthcheck` on `backend`/`worker`/`frontend`.
- **Remediation (Phase 5 & 7):** Run API/worker as non-root `USER safescope`, pin image tags & Semgrep version, add `cap_drop: [ALL]`, `no-new-privileges`, resource limits, internal vs scanner-isolated networks, and explicit healthchecks. Remove `DATABASE_URL` / secrets from dedicated ephemeral scanner containers where possible.

---

### `ENT-H04` — Production OpenAPI Exposure, Missing Request Size Limits, Cross-Org Webhook Slug Collision & Error Sanitization (**HIGH**)
- **Component:** `backend/app/main.py`, `backend/app/api/webhooks.py`
- **Attack Scenario:**
  1. In production, `/docs`, `/redoc`, and `/openapi.json` remain publicly reachable.
  2. Oversized POST bodies (e.g., 100 MB webhook JSON) consume memory with no body-size guard.
  3. `webhooks.py` loads `db.query(Repository).all()` across **every organization** and picks the first slug match (`next(...)`). If Org B registers a public repo URL matching Org A's repo slug, webhook events route to the wrong tenant (cross-tenant injection / starvation).
  4. No global exception handler guarantees stack-free JSON errors with correlation ID.
- **Impact:** Information disclosure, memory DoS, cross-tenant webhook routing confusion.
- **Evidence:** `FastAPI(...)` has no `docs_url`/`openapi_url` gate; `webhooks.py` line 125 `db.query(Repository).all()`.
- **Remediation (Phase 4 & 6):** Disable `/docs`/`/redoc`/`/openapi.json` when `APP_ENV=production`; enforce request body size middleware (e.g., 2 MB API / 5 MB webhook); require unique normalized repo slug + org-specific webhook secret or per-repo webhook path `/webhooks/github/{webhook_key}`; add global exception handler returning `{"detail": "Internal server error.", "request_id": ...}`.

---

### `ENT-H05` — Self-Reported Website Ownership Token & Fail-Open DNS Validation (**HIGH**)
- **Component:** `backend/app/api/websites.py`, `backend/app/utils/url_validator.py`, `backend/app/services/dast_service.py`
- **Attack Scenario:** A malicious analyst registers `https://victim.example.com`, reads the `verification_token` returned by `POST /api/v1/websites`, and immediately echoes it back to `POST /websites/{id}/verify` — gaining `ownership_verified=True` without proving control of `victim.example.com`. Additionally, `url_validator.py` returns `True` on `socket.gaierror` (fail-open), and ZAP resolves DNS independently (DNS rebinding window).
- **Impact:** Potential unauthorized scanning of third-party websites or internal hosts via DNS rebinding.
- **Evidence:** `verify_website()` checks `compare_digest(site.verification_token, payload.verification_token)` only; `url_validator.py` lines 57–61 allow unresolvable hosts unless ending in `.local`/`.internal`.
- **Remediation (Phase 6):** Require live DNS TXT (`_safescope-verify.<host>`) or HTTP `https://<host>/.well-known/safescope-verification.txt` verification for all non-lab (`environment != "local_lab"`) hosts; restrict token-echo verification strictly to `local_lab` with `ZAP_ALLOW_LOCAL_TESTING_TARGETS=true`. Add fail-closed DNS check option for production and document egress firewalling against DNS rebinding.

---

### `ENT-H06` — Missing DB Constraints, Versioned Migrations (Alembic), and PostgreSQL RLS (**HIGH**)
- **Component:** `backend/app/core/database.py`, `backend/app/models/models.py`
- **Attack Scenario:** Upgraded databases received nullable `organization_id` via raw `ALTER TABLE` without `FOREIGN KEY` constraints or composite unique `(organization_id, fingerprint)` on `findings`. Accidental omission of a `filter(Model.organization_id == ...)` in future code silently leaks cross-tenant rows because PostgreSQL RLS is not enabled. No migration rollback mechanism exists.
- **Impact:** Silent data integrity drift, duplicate concurrent findings, lack of defense-in-depth against ORM scoping mistakes.
- **Evidence:** `database.py` `_ensure_column()` uses `ADD COLUMN organization_id INTEGER` (no FK); `Finding` lacks `UniqueConstraint("organization_id", "fingerprint")`; no `alembic/` directory.
- **Remediation (Phase 3):** Introduce Alembic migrations with upgrade/downgrade paths, add `UniqueConstraint("organization_id", "fingerprint")` + FK indexes, enforce non-null `organization_id` on tenant-owned tables (with safe default org backfill), document/add least-privilege PostgreSQL app role, and implement optional PostgreSQL RLS policy layer with `SET LOCAL app.current_org_id` verified against connection pooling.

---

### `ENT-M01` — Single-Instance In-Memory Rate Limiter & Uncovered Endpoints (**MEDIUM**)
- **Component:** `backend/app/core/rate_limit.py`, all API routers
- **Attack Scenario:** Multi-replica API or container restarts reset limits; behind Nginx, `request.client.host` is the proxy IP (throttling all users together or bypassed); webhooks, report generation, and ML scoring lack rate limits.
- **Impact:** Abuse/DoS against CPU-intensive PDF generation, ML scoring, webhooks, and auth.
- **Remediation (Phase 8):** Implement Redis-backed sliding-window/token-bucket limiter with configurable safe fallback (fail-open for read / fail-closed or local fallback for auth), trusted proxy IP extraction, and coverage on auth, webhooks, reports, scans, and ML endpoints.

---

### `ENT-M02` — CI/CD Floating Action Tags & Missing Supply-Chain Security Jobs (**MEDIUM**)
- **Component:** `.github/workflows/ci.yml`, `backend/Dockerfile`, `frontend/package.json`
- **Attack Scenario:** Compromised upstream GitHub Action tag (`@v4`), unpinned `semgrep`, or vulnerable transitive dependency introduced unnoticed.
- **Impact:** Supply-chain compromise of CI/CD or deployed image.
- **Remediation (Phase 10):** Pin actions to reviewed commit SHAs, add `pip-audit`, `npm audit`, `bandit`/`ruff`, secret scanning (`gitleaks`), container scanning (`trivy`), and CycloneDX/SPDX SBOM generation.

---

### `ENT-M03` — Cross-Tenant `local_path` Filesystem Access & Git Clone Symlink/Hook Risks (**MEDIUM**)
- **Component:** `backend/app/api/repositories.py`, `backend/app/services/sast_service.py`
- **Attack Scenario:**
  1. Org B creates a repository with `local_path="/app/workspaces/org-a-private-repo"`. `resolve_safe_repo_path()` only checks containment inside `SEMGREP_ALLOWED_BASE_DIR`, NOT inside a per-organization subdirectory!
  2. `clone_repo_temporarily()` lacks `-c core.hooksPath=/dev/null -c core.symlinks=false` and protocol restriction (`--config protocol.file.allow=never`).
- **Impact:** **Cross-tenant source code disclosure** via SAST snippets when two orgs share `SEMGREP_ALLOWED_BASE_DIR`; symlink escape / malicious git config execution.
- **Evidence:** `sast_service.py` lines 25–39 and `clone_repo_temporarily()` lines 135–165.
- **Remediation (Phase 5):** Scope `resolve_safe_repo_path()` to `SEMGREP_ALLOWED_BASE_DIR / f"org_{org_id}"` (or explicit global allowlist for admin-only lab repos); harden `git clone` with `protocol.file.allow=never`, `core.symlinks=false`, `core.hooksPath=/dev/null`, and `--no-recurse-submodules`.

---

### `ENT-M04` — Duplicate Security Headers, Missing CSP & `localStorage` JWT Exposure (**MEDIUM**)
- **Component:** `frontend/nginx.conf`, `backend/app/main.py`, `frontend/src/context/AuthContext.jsx`
- **Attack Scenario:** Any XSS issue can exfiltrate the long-lived JWT from `localStorage`. Missing `Content-Security-Policy` weakens defense-in-depth. Both Nginx and FastAPI add duplicate headers on `/api/`.
- **Impact:** Increased blast radius of any future frontend XSS.
- **Remediation (Phase 2 & 4):** Scope Nginx security headers to static `location /` (no duplicates on `/api/`), add conservative `Content-Security-Policy` + TLS-ready `HSTS` template, and move refresh/session token handling to `HttpOnly; Secure; SameSite=Lax` cookies with CSRF protection (or double-submit token).

---

### `ENT-M05` — Unstructured Logs, No Request/Correlation IDs, No Metrics or Retention Policy (**MEDIUM**)
- **Component:** `backend/app/core/logging_config.py`, `backend/app/main.py`
- **Attack Scenario:** During incident investigation across API + Celery + Nginx, operators cannot trace a request or scan job end-to-end; plain-text logs complicate automated alerting on auth anomalies or webhook spoofing.
- **Impact:** Slower incident detection and forensics.
- **Remediation (Phase 9):** Add structured JSON logging option, `X-Request-ID` middleware (propagated to Celery tasks and error responses), Prometheus-compatible `/metrics` endpoint (internal-only/auth-gated), and documented `audit_logs` retention policy.

---

### `ENT-M06` — Default DB Pool Sizing & Missing Celery Dead-Letter / Backoff / Max-Tasks Controls (**MEDIUM**)
- **Component:** `backend/app/core/database.py`, `backend/app/services/celery_app.py`
- **Attack Scenario:** Burst load exhausts SQLAlchemy default pool; repeated failing Celery tasks lack exponential backoff, dead-letter visibility, or worker recycling (`worker_max_tasks_per_child`), risking memory leaks from Semgrep/ML.
- **Impact:** Cascading worker stalls or degraded API responsiveness under load.
- **Remediation (Phase 8):** Configure explicit `pool_size`, `max_overflow`, `pool_timeout`, `pool_recycle`; add exponential backoff (`retry_backoff=True`, `retry_jitter=True`), `worker_max_tasks_per_child`, failure-signal handler recording `retry_count`/dead-letter status, and Redis memory policy docs.

---

### `ENT-L01` — `Register.jsx` & `Reports.jsx` Missing `id`/`htmlFor` and Missing `organization_name` Field (**LOW**)
- **Component:** `frontend/src/pages/Register.jsx`, `frontend/src/pages/Reports.jsx`
- **Evidence:** Inputs lack `id`/`htmlFor`; `Register.jsx` omits `organization_name` (compounding `ENT-C01`).
- **Remediation (Phase 2):** Add `organization_name` field + accessible `id`/`htmlFor`/`autoComplete` attributes on `Register.jsx` and `Reports.jsx`.

---

### `ENT-L02` — `.env.example` & `backend/.dockerignore` Configuration Drift (**LOW**)
- **Component:** `.env.example`, `backend/.dockerignore`
- **Evidence:** `.env.example` omits `RATE_LIMIT_ENABLED`, `AUTH_RATE_LIMIT_PER_MINUTE`, `SCAN_RATE_LIMIT_PER_MINUTE`, `MAX_CONCURRENT_SCANS_PER_TARGET`, `STALE_SCAN_MINUTES`, `GIT_AUTO_CLONE_ENABLED`. `backend/.dockerignore` matches `.env` but not `.env.*` or `tests/`.
- **Remediation (Phase 7):** Sync `.env.example` with all `Settings` keys (placeholders only) and harden `backend/.dockerignore`.

---

### `ENT-L03` — Unbounded `.all()` Queries on Secondary List Endpoints (**LOW**)
- **Component:** `repositories.py`, `websites.py`, `scans.py`, `analysis.py`, `dashboard_reports.py`, `users.py`
- **Evidence:** Only `/findings/paginated` and `/users/audit-logs` enforce `limit`/`offset`.
- **Remediation (Phase 4):** Add bounded default pagination (`limit` max `200`, `offset`) across list endpoints while preserving response compatibility.
