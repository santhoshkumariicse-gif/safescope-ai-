# SafeScope AI — Batch 2, Phase 6 Acceptance Report
## Per-Repository GitHub Webhook Routing & Live DNS TXT / `.well-known` Website Ownership Verification

- **Repository:** `D:\clg project`
- **Branch:** `main`
- **Git HEAD:** `cf187b749d2582b5ae5f88293b7d719bfd911228` (no commit/push/deploy performed per strict boundary)
- **Recovery Tags:** `pre-bug-audit-bd68f64`, `pre-v1-product-55fdb14`, `pre-v2-enterprise-cf187b7`
- **Alembic Head:** `0003_phase6_webhooks_ownership` (shortened from 34 chars to 30 chars to fit PostgreSQL `alembic_version.version_num VARCHAR(32)`)
- **Overall Phase 6 Status:** **IMPLEMENTED & LOCALLY VERIFIED — External Live Domain Proof `NOT VERIFIED`**

---

## 1. Change Inventory

### New Files
- `backend/app/services/webhook_crypto.py` — AES-256-GCM encryption at rest (`whv1:`, unique 12-byte nonce, AAD `org:<id>:repo:<id>`, key rotation via `WEBHOOK_PREVIOUS_ENCRYPTION_KEYS`).
- `backend/app/services/ownership_verifier.py` — Real DNS TXT (`_safescope-verify.<hostname>`) and IP-pinned HTTP/HTTPS `.well-known` verifier (`socket.create_connection((pinned_ip, port))` + `ssl.create_default_context()` SNI + `CERT_REQUIRED`).
- `backend/alembic/versions/0003_phase6_webhooks_and_ownership.py` — Forward-only additive migration adding repo webhook columns, website verification metadata columns, `website_verification_challenges` table, `ENABLE` + `FORCE ROW LEVEL SECURITY` (4 policies), and minimal DML grants to `safescope_app`.
- `backend/tests/test_phase6_webhook_routing.py` — Per-repo webhook routing, HMAC rotation, identity checks, dedup/concurrency, failure safety, and Celery guard tests.
- `backend/tests/test_phase6_ownership_verification.py` — DNS TXT unit + lifecycle/expiry/concurrency/cross-org tests.
- `backend/tests/test_phase6_ssrf_protection.py` — Origin normalization, prohibited IPv4/IPv6/mapped/CGNAT/metadata blocking, `.well-known` validation, redirect/loop/per-hop SSRF rejection, and DNS-rebinding IP-pinning tests.

### Modified Files
- `backend/requirements.txt` — pinned `dnspython==2.9.2`.
- `backend/app/core/config.py` — added `WEBHOOK_ENCRYPTION_KEY`, `WEBHOOK_PREVIOUS_ENCRYPTION_KEYS`, `OWNERSHIP_*` settings, and production validation requiring distinct strong `WEBHOOK_ENCRYPTION_KEY`.
- `backend/app/models/models.py` — extended `Repository` and `Website`, added `WebsiteVerificationChallenge`, and `uq_repos_org_github_repo_id`.
- `backend/app/schemas/schemas.py` — added `extra="forbid"` on `RepositoryCreate`/`WebsiteCreate`/`WebsiteUpdate`/`WebsiteVerifyRequest`, plus webhook & challenge schemas.
- `backend/app/api/repositories.py` — stored `github_repo_id`/`github_owner_login`, added `GET/POST /{repo_id}/webhook`, `POST /{repo_id}/webhook/rotate`, `POST /{repo_id}/webhook/revoke` (admin-only mutating, org-scoped, one-time secret display, safe audit logs).
- `backend/app/api/webhooks.py` — added opaque route `POST /api/v1/webhooks/github/{webhook_route_id}`; eliminated `Repository.all()` from legacy `/webhooks/github`; prevented global secret from bypassing configured per-repo secrets; enforced event allowlist (`ping`, `push`, `pull_request`), delivery ID validation, atomic dedup, payload org mismatch rejection, immutable repo ID/owner/slug validation, `dispatch_failed` + `503` on enqueue failures, and tenant-scoped audit logging.
- `backend/app/services/celery_app.py` & `backend/app/services/event_manager.py` — propagated and independently verified `expected_repository_id`, `repo.organization_id`, `repo.is_active`, and `repo.is_authorized` in SAST jobs; checked `site.is_active` in DAST jobs.
- `backend/app/api/websites.py` — stored `normalized_hostname`; restricted legacy self-echo `/verify` strictly to `environment == "local_lab"` AND `ZAP_ALLOW_LOCAL_TESTING_TARGETS=true`; added `PATCH /websites/{id}` (hostname/env change invalidates `ownership_verified` and revokes pending challenges); added `dns-txt`/`well-known` challenge create/list/verify/revoke with hashed tokens (`token_hash`), TTL expiry, rate limiting, and atomic single-use `UPDATE ... WHERE status='pending'`.
- `backend/tests/test_safescope.py` — updated `test_v1_multi_org_isolation_logout_audit_and_hardening` to reflect Phase 6 hiding `verification_token` on `staging` targets.
- `docker-compose.yml`, `.env.example`, `backend/.env.example` — added `WEBHOOK_ENCRYPTION_KEY`, `WEBHOOK_PREVIOUS_ENCRYPTION_KEYS`, and `OWNERSHIP_*` variables to `backend` and `worker` allowlists (zero `POSTGRES_PASSWORD`/`MIGRATION_DATABASE_URL` in runtime containers). Generated distinct random `WEBHOOK_ENCRYPTION_KEY` in gitignored `.env` and `backend/.env` without printing it.
- `frontend/src/pages/Repositories.jsx` — added optional GitHub Repo ID/Owner inputs, per-repo webhook configure/rotate/revoke actions, one-time secret dialog (cleared from memory on close), and route display.
- `frontend/src/pages/Websites.jsx` — added DNS TXT and `.well-known` challenge UI, exact record name / file URL / in-memory expected value display, manual Verify/Revoke controls, status badges (`pending`, `verified`, `expired`, `revoked`, `failed`), and kept `local_lab` flow gated cleanly.

---

## 2. Phase 6A — Per-Repository Webhook Routing Summary

- **Encryption at Rest:** AES-256-GCM (`whv1:`) with unique 12-byte nonce,HKDF-SHA256 derived key, and AAD `org:<org_id>:repo:<repo_id>`. Supports zero-downtime master key rotation via `WEBHOOK_PREVIOUS_ENCRYPTION_KEYS`.
- **Per-Repo Secret Rotation:** Rotating moves current ciphertext to `webhook_previous_secret_encrypted` so both new and previous secrets are accepted during cutover; revoking clears route ID and both ciphertexts immediately.
- **No Global Fallback Bypass:** On the legacy `/api/v1/webhooks/github` route, if a matched repository has a per-repo secret configured, `GITHUB_WEBHOOK_SECRET` is **never** accepted.
- **No `Repository.all()`:** Both opaque and legacy routes perform narrowly scoped SQL queries (`webhook_route_id`, `github_repo_id`, or bounded `ilike` + exact normalized slug match).
- **Immutable Identity & Tenant Binding:** Validates numeric `github_repo_id`, `github_owner_login`, normalized slug, `is_active`, `is_authorized`, and rejects forged payload `organization_id` mismatches.
- **Failure Safety:** Dispatch/Redis failures mark the persisted `GitHubEvent` as `dispatch_failed` and return HTTP `503` (never silently marking failed work successful).
- **Celery Defense in Depth:** `run_sast_job_task` passes explicit `expected_repository_id`; `execute_sast_job` independently verifies `job.repository_id == expected_repository_id`, `repo.organization_id == org_id`, `repo.is_active`, and `repo.is_authorized`.

---

## 3. Phase 6B — Website Ownership Verification & SSRF/DNS-Rebinding Summary

- **Self-Echo Disabled for Non-Lab Targets:** `POST /websites/{id}/verify` rejects any target unless `environment == "local_lab"` **and** `ZAP_ALLOW_LOCAL_TESTING_TARGETS=true`. Non-lab `verification_token` is never returned.
- **DNS TXT Verification:** Exact `_safescope-verify.<normalized_hostname>` lookup via `dnspython` with bounded timeout/lifetime, multi-TXT string reassembly, constant-time token comparison, and strict rejection of NXDOMAIN/NoAnswer/Timeout/SERVFAIL, parent-domain-only records, and mixed public+private resolutions.
- **IP-Pinned HTTP `.well-known` Verification:** Fetches `<origin>/.well-known/safescope-verification` by connecting directly to the validated public IP (`socket.create_connection((pinned_ip, port))`) with TLS SNI (`server_hostname=hostname`), `check_hostname=True`, and `CERT_REQUIRED`. Enforces `max_bytes=4096`, `text/plain` content-type, rejects SafeScope self-API responses, rejects redirects by default (per-hop revalidation and loop blocking verified when enabled), rejects nonstandard ports, IP literals, embedded credentials, fragments, loopback/private/link-local/multicast/reserved/unspecified/CGNAT/metadata IPs, and IPv4-mapped IPv6 addresses.
- **Challenge Lifecycle:** CSPRNG token (`ssv_...`), SHA-256 `token_hash` persisted (never plaintext), configurable TTL (`30 min`), atomic single-use `UPDATE ... WHERE id=:cid AND organization_id=:oid AND status='pending'`, attempt cap (`10`), explicit `revoked`/`expired`/`failed`/`verified` states, and automatic invalidation on hostname/environment change.

---

## 4. Database Backup, Migration `0003`, & Idempotency

- **Pre-migration backup:** `backend/data/backups/pre_phase6_pg_20261226_043427.sql` (`3,420,120` bytes).
- **Restore verification:** Restored cleanly with `ON_ERROR_STOP=1` into isolated temp DB (`499` findings confirmed, `RESTORE_EXIT=0`), then temp DB dropped.
- **PostgreSQL `VARCHAR(32)` catch & fix:** Initial revision name `0003_phase6_webhooks_and_ownership` (34 chars) failed cleanly inside transactional DDL (`StringDataRightTruncation`). Shortened `revision` to `0003_phase6_webhooks_ownership` (30 chars).
- **Migration runs:**
  - `alembic upgrade head` (1st run): `EXIT=0` (`0002_phase3_integrity_and_rls -> 0003_phase6_webhooks_ownership`).
  - `alembic upgrade head` (2nd run, idempotency): `EXIT=0` (no-op).
  - `alembic current`: `0003_phase6_webhooks_ownership (head)`.
- **Data preservation verified via live PostgreSQL:** `organizations=1`, `users=1`, `repositories=9`, `websites=2`, `github_events=1`, `scan_jobs=15`, `findings=499`, `correlated_findings=12`, `reports=3`, `website_verification_challenges=0`.

---

## 5. Automated Test & Build Results

- **Combined Single-Process Pytest Run (ALL 7 suites):**
  ```
  tests/test_safescope.py .................                                [ 26%]
  tests/test_batch1_security.py .......                                    [ 36%]
  tests/test_phase3_database.py ..                                         [ 40%]
  tests/test_phase4_api_security.py ....                                   [ 46%]
  tests/test_phase6_webhook_routing.py ...                                 [ 50%]
  tests/test_phase6_ownership_verification.py ..                           [ 53%]
  tests/test_phase6_ssrf_protection.py ..............................      [100%]
  ====================== 65 passed, 18 warnings in 32.28s =======================
  ```
- **Frontend Production Build (`npm.cmd run build`):** `EXIT=0`, `2100 modules transformed`, built in `4.56s` (`dist/assets/index-Vp0BGb41.js`).

---

## 6. Live Clean Docker Rebuild & Runtime Verification

- **Compose Config:** `docker compose config --quiet` → `EXIT=0`.
- **Clean Rebuilds:** `backend`, `worker`, `frontend`, and `migrate` rebuilt cleanly (`postgres`, `redis`, and volumes untouched).
- **Runtime DB Identities & Env Hygiene:**
  - `backend`: `('safescope_app', 'safescope_app', False, False)` — `HAS_POSTGRES_PASSWORD: False`, `HAS_MIGRATION_DATABASE_URL: False`, `HAS_WEBHOOK_ENCRYPTION_KEY: True`.
  - `worker`: `('safescope_app', 'safescope_app', False, False)` — `WORKER_HAS_POSTGRES_PASSWORD: False`, `WORKER_HAS_MIGRATION_DATABASE_URL: False`, `WORKER_HAS_WEBHOOK_ENCRYPTION_KEY: True`.
- **Live PostgreSQL RLS (`safescope_app`):**
  - `RLS_FLAGS`: `github_events`, `repositories`, `website_verification_challenges` all `(relrowsecurity=True, relforcerowsecurity=True)`.
  - `WVC_POLICIES`: `rls_wvc_delete`, `rls_wvc_insert`, `rls_wvc_select`, `rls_wvc_update`.
  - No-context query: `0` rows (fail-closed).
  - Org A vs Org B live test: `SELECT`/`UPDATE`/`DELETE` returned `0` rows, cross-tenant `INSERT` raised `ProgrammingError` (`CROSS_TENANT_WVC_INSERT_BLOCKED=True`). Temp test rows cleaned up (`LIVE_RLS_TEMP_CLEANUP=DONE`).
- **Celery Ping:** `celery@55d75a2efceb: OK pong` (`1 node online`).
- **Direct & Nginx Health + Phase 4 Controls:**
  - Direct `http://127.0.0.1:8000/api/v1/health`: `200`, `X-Request-ID` present, `X-Content-Type-Options: nosniff`, `database_ok=True`, `redis_ok=True`, `celery_enabled=True`, `ml_model_loaded=True`, `shap_available=True`.
  - Nginx `http://127.0.0.1:5173/api/v1/health`: `200`, `X-Request-ID` present, `X-Content-Type-Options: nosniff`.
  - Oversized webhook body (`>5 MiB`): HTTP `413`.
  - Production `create_app()` check in container: `/docs`, `/redoc`, `/openapi.json` → `404`, `404`, `404`.

---

## 7. Protected Research File Hashes & Secret Hygiene

| File | SHA-256 | Baseline Match |
|---|---|---|
| `ml/datasets/verified_findings.csv` | `1152FF27AE8E367639DA733D9E1920EFBED3FA4537489C1535E68220875EB00F` | YES |
| `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json` | `FD201FEB3EE5CF66C96CE040EFE8F657183282DB674467B90216D797F24CEF17` | YES |

- Tracked `.env`, `backend/.env`, `.sql`, `.db`, `.joblib`, or `backups/` files: **`0`**.

---

## 8. Limitations & Remaining External Acceptance Steps

- **Live External DNS TXT Proof:** **`NOT VERIFIED`** (unit/API tests used mocked `dnspython` resolvers; no user-owned external domain was provided).
  - *Acceptance step:* Register a user-owned staging domain, create a DNS TXT challenge, publish `_safescope-verify.<host>` with the issued token, wait for public DNS propagation, and click **Verify Ownership**.
- **Live External HTTP `.well-known` Proof:** **`NOT VERIFIED`** (unit/SSRF/DNS-rebinding tests used mocked sockets; no user-owned public HTTPS endpoint was provided).
  - *Acceptance step:* Host the issued token verbatim at `https://<host>/.well-known/safescope-verification` with `Content-Type: text/plain` (no redirects, valid CA TLS cert) and click **Verify Ownership**.
- **Live GitHub.com Webhook Delivery:** **`NOT VERIFIED`** (tested locally with signed payloads; requires a public HTTPS ingress/tunnel connected to a real authorized GitHub test repository).
- **Phase 4 Rate Limiter on Direct HTTP Check:** Not re-tested with burst flood in this run (covered in `test_phase4_api_security.py` and Phase 4 report).
- **No Commit/Push/Deploy:** All Batch 1, Phase 3, Phase 4, and Phase 6 changes remain uncommitted on `main` per project boundaries.
