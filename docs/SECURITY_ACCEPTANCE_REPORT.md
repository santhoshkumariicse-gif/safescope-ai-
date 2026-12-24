# SafeScope AI v1.0 — Security Acceptance Report

**Date:** 2026-12-24  
**Scope:** Defensive application security review of the SafeScope AI v1.0 codebase and local Docker deployment.

---

## Security Control Matrix

| Control Area | Status | Evidence / Remaining Gap |
| --- | --- | --- |
| **Authentication & Session Revocation** | **VERIFIED LIVE** | `bcrypt` (12 rounds), JWT with `tv` (`token_version`), `POST /auth/logout` & `POST /auth/change-password` increment `token_version` and immediately revoke prior tokens (`401` verified live & in pytest). |
| **Authorization & RBAC** | **VERIFIED LIVE** | `require_roles(...)` guards all mutating/admin routes; last active org admin cannot be demoted or disabled; `viewer` cannot read website `verification_token`. |
| **Organization / Tenant Isolation** | **VERIFIED LIVE** | Every core table (`users`, `repositories`, `websites`, `github_events`, `scan_jobs`, `findings`, `correlated_findings`, `reports`, `audit_logs`) is scoped by `organization_id`. Live PostgreSQL test proved Org B sees `0` Org A records. |
| **Audit Logging** | **VERIFIED LIVE** | `register`, `login`, `logout`, `change_password`, `create_user`, `role_update`, `status_update`, `finding_verify`, `correlation_review`, `scan_cancel`, `webhook_retry`, and repo/website CRUD logged to `audit_logs`; admin-only org-scoped `GET /users/audit-logs`. |
| **SQL Injection** | **VERIFIED** | SQLAlchemy ORM parameterized queries everywhere; additive DDL migration uses static hardcoded column names/types only. |
| **XSS & Report Injection** | **VERIFIED** | React escapes rendered strings by default; ReportLab PDF title escaped with `xml.sax.saxutils.escape()`; repository URL scheme restricted to `http`/`https`. |
| **SSRF & Active DAST Gates** | **VERIFIED** | `url_validator.py` blocks non-HTTP(S), embedded creds, cloud metadata, loopback/private/link-local/reserved IPs unless explicit local lab flag is set; dual active-scan approval gates; production active scan rejected. *Gap: Full DNS-rebinding socket pinning inside ZAP requires egress firewalling in prod.* |
| **Path Traversal & File Handling** | **VERIFIED** | Semgrep target & OSS snippet reader restricted strictly inside `SEMGREP_ALLOWED_BASE_DIR`; PDF downloads restricted strictly inside `REPORTS_DIR` (`403` tested). |
| **Command Injection & Subprocess Secrets** | **VERIFIED** | Semgrep & `git clone` invoked with list args (`shell=False`), minimal allowlisted env (no `SECRET_KEY`, `DATABASE_URL`, `GITHUB_TOKEN`, or `ZAP_API_KEY`), `GIT_TERMINAL_PROMPT=0`, and timeouts. |
| **Webhook Validation & Integrity** | **VERIFIED** | HMAC-SHA256 constant-time check (`hmac.compare_digest`), malformed JSON `400`, exact normalized `owner/repo` slug match, delivery ID uniqueness + `IntegrityError` handling. |
| **Rate Limiting & Concurrency** | **IMPLEMENTED / TESTED** | Single-instance sliding-window rate limiter on `/auth/login`, `/auth/register`, and `/scans/*`; `MAX_CONCURRENT_SCANS_PER_TARGET=2`. *Gap: Needs Redis-backed store for multi-replica prod.* |
| **CORS & Security Headers** | **VERIFIED LIVE** | Explicit CORS methods & headers allowlist; `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`. *Note: Proxied `/api/` responses currently carry headers from both FastAPI and Nginx (harmless duplication — tidy Nginx `location /` vs `location /api/` in next polish).* |
| **Secrets & Git Hygiene** | **VERIFIED** | `0` `.env`, `.db`, `.joblib`, `backend/data`, or `lab_admin` files tracked in Git; production startup rejects default `SECRET_KEY` / `GITHUB_WEBHOOK_SECRET`. |
| **Container Privileges & Network Exposure** | **PARTIALLY VERIFIED** | PostgreSQL (`5432`) and Redis (`6379`) are NOT published to host; all exposed ports bind to `127.0.0.1`. *Gap: `backend/Dockerfile` still runs as `root`; add non-root `USER` + rebuild when online.* |
| **Dependency Vulnerability Audit** | **NOT TESTED** | `pip-audit` / `npm audit` were not executed in this offline environment; add them to GitHub Actions when online. |
