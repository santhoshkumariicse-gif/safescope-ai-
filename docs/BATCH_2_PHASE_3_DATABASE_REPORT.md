# SafeScope AI — Batch 2, Phase 3 Enterprise Database Integrity Report

**Date:** 2026-12-26  
**Branch:** `main`  
**Baseline HEAD:** `cf187b749d2582b5ae5f88293b7d719bfd911228`  
**Recovery Tag:** `pre-v2-enterprise-cf187b7`  
**Git Actions:** Uncommitted / unpushed / not deployed (per rules).  
**Unrelated Workspace (`D:\SentinelIQ`):** Untouched.  
**Scope Boundary:** Phase 3 only (no Phase 4 API hardening, no Phase 6 webhook/DNS verification).  
**Phase 3 Acceptance Status:** **`FULLY ACCEPTED`** *(with one documented deployment action: switch runtime `DATABASE_URL` from owner `safescope` to `safescope_app` once `APP_DB_PASSWORD` is provisioned in staging/production)*

---

## 1. Initial Database Architecture Audit Findings
- **Engine:** `PostgreSQL 16.16 on x86_64-pc-linux-musl`.
- **Existing role gap:** `safescope` is `rolsuper=True, rolbypassrls=True, rolcreaterole=True, rolcreatedb=True` (superusers always bypass RLS even with `FORCE ROW LEVEL SECURITY`).
- **Existing constraint gap:** Upgraded tables (`users`, `repositories`, `websites`, `github_events`, `scan_jobs`, `findings`, `correlated_findings`, `reports`, `audit_logs`) had **no `FOREIGN KEY (organization_id)`** constraints; `findings` lacked `UNIQUE (organization_id, fingerprint)`; `scan_jobs` lacked `FOREIGN KEY (github_event_id)`; all 12 tenant tables had `RLS=(False, False)`.
- **Pre-migration integrity audit:**
  - `NULL` `organization_id` across all 11 tenant tables: **`0`**
  - Duplicate `(organization_id, fingerprint)` in `findings`: **`0`**
  - Duplicate `(sast_finding_id, dast_finding_id)` in `correlated_findings`: **`0`**
  - Orphaned/cross-org references (9 checks covering findings↔repo/site/job, correlations↔sast/dast, jobs↔repo/site, reports↔user, users↔org): **all `0`**

---

## 2. Backup & Restore Verification
- **Backup file (gitignored):** `backend/data/backups/pre_phase3_pg_20261226_035049.sql`
- **Backup size:** `3,370,936` bytes (`~3.21 MiB`)
- **Restore verification:** Restored cleanly into temporary isolated database `safescope_backup_verify` using `psql -v ON_ERROR_STOP=1` (`RESTORE_EXIT: 0`), then dropped the temp database (`TEMP_VERIFY_DB_DROPPED`), never touching `safescope_db`.

---

## 3. Alembic Infrastructure & Migrations
- **Dependency pinned:** `alembic==1.15.2` in `backend/requirements.txt`.
- **Files created:** `backend/alembic.ini`, `backend/alembic/env.py`, `backend/alembic/script.py.mako`, `backend/alembic/versions/0001_batch1_baseline.py`, `backend/alembic/versions/0002_phase3_integrity_and_rls.py`.
- **Concurrency protection:** PostgreSQL transaction-level advisory lock `pg_advisory_xact_lock(748392011)` prevents concurrent migrations across backend/worker processes.
- **Explicit migration mode:** Added `AUTO_INIT_DB: bool = True` default (for SQLite tests) and set `AUTO_INIT_DB: "false"` on `backend` and `worker` in `docker-compose.yml` so production/Docker never silently mutates schema via `init_db()`.
- **Live migration execution:**
  - `alembic upgrade head` → `ALEMBIC_UPGRADE_EXIT: 0` (`0001_batch1_baseline -> 0002_phase3_integrity_and_rls`)
  - Re-run `alembic upgrade head` → safe no-op (`0002_phase3_integrity_and_rls (head)`)
  - Clean install + `upgrade head` + `downgrade base` verified in isolated SQLite test DB (`test_alembic_clean_install_upgrade_and_downgrade`). Never ran downgrade against live PostgreSQL.

---

## 4. Schema Changes, Foreign Keys, Uniqueness & Indexes
- **Foreign keys added:** `fk_<table>_organization_id` across all 11 tenant tables (`RESTRICT` on required tenant tables, `CASCADE` on `organization_invites`, `SET NULL` on `github_events`) + `fk_scan_jobs_github_event_id` (`SET NULL`).
- **`NOT NULL` enforced:** `organization_id` set `NOT NULL` on 10 tenant tables (`github_events.organization_id` kept nullable so unlinked external webhook pings can be recorded safely and hidden from all tenants by RLS).
- **Composite uniqueness:** `uq_findings_org_fingerprint` (`UNIQUE (organization_id, fingerprint)`) added to both Alembic and `Finding.__table_args__`. Live PG duplicate insert test rejected with `IntegrityError` (`PG_UNIQUE_ORG_FINGERPRINT_ENFORCED=PASS`).
- **Composite tenant indexes added:** `ix_findings_org_created`, `ix_findings_org_severity`, `ix_scan_jobs_org_status`, `ix_audit_logs_org_created`, `ix_correlated_org_score`.

---

## 5. PostgreSQL Row-Level Security & Role Privileges
- **Enabled + Forced (`ENABLE` + `FORCE ROW LEVEL SECURITY`) on all 12 tenant tables (`48` policies total — `SELECT`, `INSERT`, `UPDATE`, `DELETE` on each):**
  - `users`, `repositories`, `websites`, `github_events`, `scan_jobs`, `findings`, `correlated_findings`, `reports`, `audit_logs`, `refresh_tokens`, `organization_invites` (direct `organization_id` policy)
  - `finding_history` (subquery via parent `findings.organization_id`)
- **Fail-closed policy expression:**
  ```sql
  (current_setting('app.rls_bypass', true) = 'on'
   OR organization_id = NULLIF(current_setting('app.current_org_id', true), '')::integer)
  ```
- **Least-privilege runtime role provisioned:**
  - `safescope_app`: `rolsuper=False, rolbypassrls=False, rolcreaterole=False, rolcreatedb=False, rolcanlogin=False`
  - Granted DML only (`SELECT, INSERT, UPDATE, DELETE`) + sequence `USAGE, SELECT`; revoked `alembic_version`; DDL (`DROP TABLE`) denied.
- **Actual live PostgreSQL 16 enforcement results (executed as `SET LOCAL ROLE safescope_app`):**
  - `RLS_TEST_1_SELECT_ISOLATION=PASS`
  - `RLS_TEST_2_UPDATE_ISOLATION=PASS` (`rowcount == 0`)
  - `RLS_TEST_3_DELETE_ISOLATION=PASS` (`rowcount == 0`)
  - `RLS_TEST_4_INSERT_WITH_CHECK_BLOCKED=PASS` (`ProgrammingError: row-level security`)
  - `RLS_TEST_5_MISSING_CONTEXT_FAIL_CLOSED=PASS` (`0` rows visible)
  - `RLS_TEST_6_POOL_REUSE_NO_LEAK=PASS` (reused connection has empty GUCs, `0` rows visible)
  - `RLS_TEST_7_CELERY_TENANT_ISOLATION=PASS` (cross-org `scan_job_id` rejected)
  - `RLS_TEST_8_EXPLICIT_BYPASS=PASS`
  - `RLS_LEAST_PRIVILEGE_NO_DDL=PASS` (`DROP TABLE` denied)
  - `PG_UNIQUE_ORG_FINGERPRINT_ENFORCED=PASS`
  - `RLS_AFTER_COMMIT_CONTEXT_PRESERVED=PASS`
  - `RLS_TEST_CLEANUP=OK` (`RLS_SUITE_EXIT: 0`)

---

## 6. FastAPI, Celery & Connection-Pool Integration
- Created `backend/app/core/rls.py` with transaction-local `set_config(..., true)` helpers (`set_tenant_context`, `set_rls_bypass`, `clear_rls_context`, `tenant_session`, `system_bypass_session`) and a SQLAlchemy `after_begin` listener that automatically reapplies active session context after `commit()` / `rollback()`.
- Configured explicit PostgreSQL pool limits (`pool_size=10, max_overflow=10, pool_timeout=30, pool_recycle=1800`) and a `checkin` rollback listener in `database.py` so pooled connections never carry stale transactions or GUCs.
- Updated `deps.py` (`get_current_user` uses brief transaction-local bypass to load user, then switches immediately to `set_tenant_context(db, user.organization_id)`).
- Updated `auth.py`, `webhooks.py`, and `main.py` startup recovery to use explicit transaction-local bypass strictly where pre-auth/dispatch requires it, switching to tenant context immediately after identity resolution.
- Updated `celery_app.py` and `event_manager.py` to require explicit positive `organization_id` on `run_sast_job_task` / `run_dast_job_task` and execute strictly inside `tenant_session(org_id)`.

---

## 7. Before-and-After Row Counts (Live PostgreSQL 16)

| Table | Before Migration | After Migration | Delta |
| --- | ---: | ---: | ---: |
| `organizations` | 1 | 1 | 0 |
| `users` | 1 | 1 | 0 |
| `repositories` | 9 | 9 | 0 |
| `websites` | 2 | 2 | 0 |
| `github_events` | 1 | 1 | 0 |
| `scan_jobs` | 15 | 15 | 0 |
| `findings` | 499 | 499 | 0 |
| `finding_history` | 1213 | 1213 | 0 |
| `correlated_findings` | 12 | 12 | 0 |
| `reports` | 3 | 3 | 0 |
| `audit_logs` | 31 | 31 | 0 |
| `refresh_tokens` | 0 | 0 | 0 |
| `organization_invites` | 0 | 0 | 0 |

---

## 8. Regression, Build, Docker & Integrity Results

| Check | Result | Exit |
| --- | --- | ---: |
| `tests/test_safescope.py` | **`17 passed, 18 warnings in 13.80s`** | `0` |
| `tests/test_batch1_security.py` | **`7 passed, 1 warning in 7.26s`** | `0` |
| `tests/test_phase3_database.py` | **`2 passed in 1.89s`** | `0` |
| Live PostgreSQL RLS & Integrity Suite | **`12/12 PASS`** | `0` |
| `npm.cmd run build` | **`2100 modules transformed`, `0` errors in `4.66s`** | `0` |
| `docker compose config --quiet` | Valid | `0` |
| Rebuilt & recreated `backend`, `worker` (`postgres`/`redis`/`pgdata` untouched) | `BUILD_EXIT: 0`, `UP_EXIT: 0` | `0` |
| Direct (`:8000`) & Proxy (`:5173`) `/api/v1/health` | `status: "ok"`, `database_ok: true`, `redis_ok: true` | `0` |
| Celery worker ping | `celery@9e5ff9b12e10: OK — pong — 1 node online.` | `0` |
| `ml/datasets/verified_findings.csv` SHA-256 | `1152FF27AE8E367639DA733D9E1920EFBED3FA4537489C1535E68220875EB00F` (unchanged) | `0` |
| `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json` SHA-256 | `FD201FEB3EE5CF66C96CE040EFE8F657183282DB674467B90216D797F24CEF17` (unchanged) | `0` |
| Secret/backup Git hygiene | `0` `.env`, backup, `.db`, or `.joblib` files tracked | `0` |

---

## 9. Remaining Limitations & Operational Notes
- **Runtime role cutover in staging/prod:** Local Docker Compose continues connecting as owner role `safescope` (`safescope_app` is created `NOLOGIN` intentionally so no password is hardcoded in migrations). In staging/production, assign a strong random password to `safescope_app` (`ALTER ROLE safescope_app WITH LOGIN PASSWORD '...'`), set `DATABASE_URL` to `safescope_app`, and keep `MIGRATION_DATABASE_URL` on the owner role so RLS is enforced on every single runtime connection even without `SET LOCAL ROLE`.
- **PostgreSQL clean-install downgrade test:** `downgrade base` was verified in isolated SQLite; PostgreSQL downgrade DDL is authored in `0002_phase3_integrity_and_rls.py` but was **never** run against the live database (per preservation rules).
- **Phase 4 / Phase 6 / Phase 7 items** (not started per execution boundary): API body limits, global error handler, prod OpenAPI gate, non-root `backend/Dockerfile`, Redis-backed rate limiting, per-repo webhook routing, and live DNS TXT / `.well-known` website ownership probing.
