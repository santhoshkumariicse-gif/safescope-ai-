# SafeScope AI v2.0 — Enterprise Gap Analysis & Prioritized Remediation Plan

**Baseline:** `cf187b749d2582b5ae5f88293b7d719bfd911228` (`PILOT READY`)  
**Target:** Hardened, independently testable enterprise-grade release.

---

## Enterprise Capability Gap Matrix

| Phase | Domain | Current v1.0 State | Target v2.0 State | Priority |
| --- | --- | --- | --- | --- |
| **Phase 2** | **Identity & Access Security** | Bcrypt, 60m HS256 JWT, `tv` revocation (defaults missing `tv` to `1`), no refresh tokens, no MFA, **CRITICAL** default-org auto-join (`ENT-C01`), no per-account lockout | Close `ENT-C01` (require org name or invite), fail-closed `tv`/`org`/`typ` claims, 15m access + hashed rotating refresh tokens with reuse detection, optional TOTP MFA, persistent login lockout, `Register.jsx`/`Reports.jsx` a11y + org input | **P0** |
| **Phase 3** | **Multi-Tenant Data Security** | App-layer `organization_id` filters, nullable DDL migration without FK or composite unique constraint, no Alembic, no RLS | Alembic migrations, non-null FKs + `(organization_id, fingerprint)` unique constraint, tenant-aware tasks/reports/dedup tests, optional PostgreSQL RLS defense-in-depth, least-privilege DB role script | **P0** |
| **Phase 4** | **API & Web App Security** | Good baseline (ORM, XML escape, CORS allowlist, headers); `/docs` exposed in prod, no body limit, no global error handler, duplicated headers, no CSP, unbounded list endpoints | Prod-gate `/docs`/`/openapi.json`, body-size middleware, sanitized global exception handler + `X-Request-ID`, deduplicate Nginx headers + add CSP, bound list endpoints | **P1** |
| **Phase 5** | **Scanner & Worker Isolation** | Minimal env + base-dir check + `TimeoutExpired` + `cancel_requested`; runs as **`root`**, shared `local_path` across orgs (`ENT-M03`), no git hook/symlink blocks, no cgroup limits | Per-org workspace scoping (`org_<id>/`), hardened `git clone`, symlink checks, non-root `USER safescope`, Docker `cap_drop`/`no-new-privileges`/CPU/RAM/PID limits, isolated scanner network design | **P0** |
| **Phase 6** | **Webhook & Integration Security** | HMAC-SHA256, exact slug match, dedup ID, retry API; global slug match across orgs, token-echo website verification, fail-open DNS on `gaierror` | Org/per-repo webhook routing + secret rotation support, live DNS TXT / HTTPS `.well-known` ownership verifier (keeping token-echo strictly for `local_lab`), fail-closed prod DNS validation | **P1** |
| **Phase 7** | **Infrastructure & Deployment** | Internal Postgres/Redis, dynamic Nginx DNS, Compose `config` valid; unpinned base images/Semgrep, root backend, no staging/prod compose overrides, no tested backup script | Pinned images/Semgrep, non-root Dockerfiles, `docker-compose.prod.yml` (resource limits, `cap_drop`, `read_only` where safe, TLS proxy template), `.env.example`/`.dockerignore` sync, verified backup/restore scripts | **P1** |
| **Phase 8** | **Rate Limiting & Resilience** | Single-node in-memory limiter (auth + scans only), default DB pool, no Celery exponential backoff/DLQ/max-tasks | Redis-backed sliding-window limiter with safe fallback across auth/webhooks/reports/scans/ML, explicit DB pool config, Celery backoff + jitter + `worker_max_tasks_per_child` + failure hook | **P1** |
| **Phase 9** | **Monitoring & Incident Response** | Plain-text logs, `/api/v1/health` DB/Redis probe | Structured JSON logs, `X-Request-ID` propagation, auth/webhook anomaly logging, `/metrics` endpoint, audit retention guidance, incident response & DR runbooks | **P2** |
| **Phase 10** | **CI/CD & Supply Chain** | Basic `ci.yml` (pytest, vite build, secret grep, docker build) with floating `@v4`/`@v5` tags | SHA-pinned actions, `pip-audit`, `npm audit`, `bandit`/`ruff`, `gitleaks`, `trivy`, SBOM generation (`cyclonedx`/Syft), release approval gates | **P2** |
| **Phase 11** | **Testing & Acceptance** | `17/17` pytest, live PostgreSQL Scenario E | Expanded tests for `ENT-C01`, refresh rotation/reuse, TOTP MFA, per-org `local_path` traversal, DNS TXT mock, body limit, error sanitization, Redis rate limiter, backup restore, plus runtime checks once Docker starts | **P0/P1** |
| **Phase 12** | **Final Release Docs** | v1.0 pilot docs | All 7 v2.0 acceptance/runbook/checklist documents with exact evidence | **P2** |

---

## Recommended Controlled Execution Sequence
1. **Batch 1 (Immediate — P0 Critical Security Fixes):** Phase 2 (`ENT-C01`, fail-closed JWT `tv`/`org`/`typ`, refresh-token rotation + reuse detection, login lockout, optional TOTP MFA, `Register.jsx`/`Reports.jsx` updates) + `ENT-M03` per-org `local_path` & hardened `git clone`.
2. **Batch 2 (P0/P1 Data & API Hardening):** Phase 3 (unique constraints, FKs, Alembic baseline, RLS policy SQL/helper) + Phase 4 (prod OpenAPI gate, body size limit, global error handler, `X-Request-ID`, CSP, Nginx header dedup, list pagination bounds) + Phase 6 (per-repo webhook routing, real DNS TXT / `.well-known` verifier).
3. **Batch 3 (P1 Resilience, Logging & Infrastructure):** Phase 8 (Redis rate limiter, DB pool tuning, Celery backoff/max-tasks) + Phase 9 (JSON structured logging, `/metrics`) + Phase 5/7 (non-root pinned Dockerfiles, `docker-compose.prod.yml`, `.env.example`/`.dockerignore` sync, backup/restore scripts).
4. **Batch 4 (P2 Supply Chain, Tests & Release Docs):** Phase 10 (hardened `ci.yml`) + Phase 11 (comprehensive test expansion + live verification when Docker Desktop is running) + Phase 12 (all 7 final v2.0 documents).

> **Note:** No application code was modified in Phase 1. Awaiting confirmation to proceed with Batch 1 (Phase 2 Identity & Access Security + `ENT-M03` scanner workspace isolation).
