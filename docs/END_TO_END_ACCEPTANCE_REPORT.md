# SafeScope AI v1.0 — End-to-End Acceptance Report

**Date:** 2026-12-24  
**Environment:** Windows 10 (`15.7 GB` RAM), Docker Desktop `v4.103.0`, PostgreSQL 16, Redis 7, Celery, Semgrep CE, OWASP ZAP `2.17.1`, OWASP Juice Shop, WebGoat, Python `3.12.10`, Node `v26.15.1`.

---

## Acceptance Scenarios (Honest Execution Status)

| Scenario | Description | Status | Actual Evidence |
| --- | --- | --- | --- |
| **Scenario A — GitHub code monitoring** | Webhook HMAC → dedup → `commit_sha`/`branch`/`github_event_id` → retry → Semgrep scan → findings | **PARTIALLY VERIFIED** | HMAC validation, malformed JSON `400`, exact slug matching, dedup IDs, and retry API passed pytest (`17/17`). Real Semgrep binary scanned local authorized lab repos (`20` findings persisted). **Live GitHub.com external push → auto-clone** is **NOT TESTED** in this local offline-tunnel environment. |
| **Scenario B — Website monitoring (DAST)** | Ownership gate → SSRF guard → passive + approved active ZAP scan → normalized alerts → PDF report | **VERIFIED LIVE** | OWASP Juice Shop & WebGoat scanned live (`479` findings incl. active SQLi `#499`). SSRF/private-IP/metadata/production-active gates passed pytest. PDF generated with XML-escaped title & path containment. *Note: Ownership verification uses token echo for local lab rather than public DNS TXT probe.* |
| **Scenario C — Correlation & ML** | Same-app org-scoped correlation → candidate statuses → batch ML (`rf-real-v2-audited`) → SHAP | **VERIFIED LIVE** | `12` persisted correlation pairs in live PostgreSQL; `same_app_only=True` default verified; `PATCH /correlations/{id}` analyst review (`manually_verified`, `rejected`, `insufficient_evidence`) verified in pytest. Batch ML scored `499` live findings in **`81.3 ms`** with **`499/499` exact parity**; `GET /ml/status` returns `production_validated: false`. |
| **Scenario D — Reliability & recovery** | Backend/worker/frontend restart → Nginx routing → DB persistence → cancel & stale recovery | **VERIFIED LIVE** | Restarted `backend`, `worker`, `frontend` cleanly: `/api/v1/health` returned `database_ok: true`, `redis_ok: true` both direct (`:8000`) and proxied (`:5173`); Celery `celery@b3f82da37284` responded `OK — pong`; `499` findings persisted cleanly across org migration. Cancel & `recover_stale_jobs()` verified in pytest. *(In-flight worker kill mid-active-ZAP scan was **NOT TESTED**.)* |
| **Scenario E — Multi-user & org isolation** | Independent Org A / Org B accounts → cross-org access rejected → viewer token redaction → logout revocation | **VERIFIED LIVE** | Verified **both** in pytest (`test_v1_multi_org_isolation_logout_audit_and_hardening`) **and** live against PostgreSQL 16: Org B (`Temp Acceptance Org B`) observed `findings=0 repos=0 sites=0 corr=0 reports=0 dash_total=0` while Default Org held `499` findings, `9` repos, `2` sites, `12` correlations. `POST /auth/logout` revoked Org B's JWT immediately (`401`). Temporary Org B records cleaned up afterward. |

---

## Live Performance Measurements (PostgreSQL 16, 499 Real Findings)

| Endpoint | Measured Latency | Notes |
| --- | ---: | --- |
| `GET /api/v1/dashboard/overview` | **`42.7 ms`** | SQL `GROUP BY` aggregates, org-scoped |
| `GET /api/v1/findings/paginated?limit=25&offset=0` | **`31.6 ms`** | Server-side pagination + total (`499`) |
| `POST /api/v1/ml/predict-all` | **`81.3 ms`** | Vectorized `rf-real-v2-audited`, `499/499` parity (`57.6 ms` warm previously) |
| `GET /api/v1/findings/grouped` | **`30.3 ms`** *(prior pass)* | `499` → `13` root-cause groups (`97.39%` reduction) |

*Note: Concurrency load testing (e.g., 50+ simultaneous users or 10k+ findings) was **NOT TESTED** in this pass.*

---

## Automated Checks Summary
- **Backend pytest:** `17 passed, 18 warnings, 0 failed` (`7.47s`)
- **Frontend production build:** `npm.cmd run build` → `2100 modules transformed`, `0` errors (`4.01s`, `dist/assets/index-DVQO0Qfy.js` `754.77 kB`, gzip `217.50 kB`)
- **Docker Compose validation:** `docker compose config --quiet` → exit `0`
- **Protected research SHA-256:**
  - `ml/datasets/verified_findings.csv`: `1152FF27AE8E367639DA733D9E1920EFBED3FA4537489C1535E68220875EB00F` (unchanged)
  - `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json`: `FD201FEB3EE5CF66C96CE040EFE8F657183282DB674467B90216D797F24CEF17` (unchanged)
