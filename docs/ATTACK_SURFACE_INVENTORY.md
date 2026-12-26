# SafeScope AI v2.0 — Attack Surface Inventory

**Baseline Commit:** `cf187b749d2582b5ae5f88293b7d719bfd911228`  
**Total Registered FastAPI Routes:** `47` (`43` application routes under `/api/v1/*`, `4` framework doc routes)

---

## 1. Public / Unauthenticated Endpoints

| Method | Path | Auth | Rate Limit | Key Inputs / Exposure Risk |
| --- | --- | --- | --- | --- |
| `GET` | `/api/v1/health` | Public | None | DB/Redis probe status, feature flags (low info exposure; avoid leaking internal hosts) |
| `POST` | `/api/v1/auth/register` | Public | In-memory `30/min` | **CRITICAL (`ENT-C01`)**: omitting `organization_name` joins Default Org |
| `POST` | `/api/v1/auth/login` | Public | In-memory `30/min` | Credential stuffing / password spraying target |
| `POST` | `/api/v1/webhooks/github` | HMAC-SHA256 | None | Untrusted JSON body, delivery ID replay, cross-org slug match |
| `GET` | `/docs`, `/redoc`, `/openapi.json`, `/docs/oauth2-redirect` | Public | None | **HIGH (`ENT-H04`)**: disable when `APP_ENV=production` |

---

## 2. Authenticated API Endpoints (40 Routes)

| Group | Routes | Roles | Org Scoped? | Pagination? |
| --- | --- | --- | --- | --- |
| **Auth** | `GET /auth/me`, `GET /auth/organization`, `POST /auth/logout`, `POST /auth/change-password` | Any active user | Yes | N/A |
| **Users & Audit** | `GET /users`, `POST /users`, `PATCH /users/{user_id}/role`, `PATCH /users/{user_id}/status`, `GET /users/audit-logs` | `admin` | Yes | Audit logs capped (`limit<=500`); `GET /users` unbounded |
| **Repositories** | `GET /repositories`, `POST /repositories`, `DELETE /repositories/{repo_id}` | Any read; `admin`/`analyst` write | Yes (DB); **NO** on `local_path` FS (`ENT-M03`) | Unbounded |
| **Websites** | `GET /websites`, `POST /websites`, `POST /websites/{website_id}/verify`, `DELETE /websites/{website_id}` | Any read (`verification_token` redacted for `viewer`); `admin`/`analyst` write | Yes | Unbounded |
| **Findings** | `GET /findings`, `GET /findings/paginated`, `GET /findings/grouped`, `GET /findings/{finding_id}`, `PATCH /findings/{finding_id}` | Any read; `admin`/`analyst` patch | Yes | `/paginated` bounded; `/findings` optional |
| **Scans** | `GET /scans`, `GET /scans/{job_id}`, `POST /scans/sast/{repo_id}`, `POST /scans/dast/{website_id}`, `POST /scans/{job_id}/cancel`, `POST /scans/recover-stale` | Any read; `admin`/`analyst` trigger/cancel; `admin` recover | Yes | Unbounded |
| **Webhooks** | `GET /webhooks/events`, `POST /webhooks/events/{event_id}/retry` | Any read; `admin`/`analyst` retry | Yes | Events capped (`limit 50`) |
| **Correlations** | `GET /correlations`, `POST /correlations/run`, `PATCH /correlations/{corr_id}` | Any read; `admin`/`analyst` run/review | Yes | Unbounded |
| **ML & SHAP** | `GET /ml/status`, `POST /ml/predict-all`, `GET /ml/explain/{finding_id}` | Any read/explain; `admin`/`analyst` batch | Yes (findings) | N/A (CPU-bound, no rate limit) |
| **Dashboard** | `GET /dashboard/overview` | Any active user | Yes (SQL `GROUP BY`) | Top 6 recent |
| **Reports** | `GET /reports`, `POST /reports/generate`, `GET /reports/{report_id}/download` | Any read/download; `admin`/`analyst` generate | Yes | Unbounded (PDF gen unthrottled) |

---

## 3. Infrastructure & External Surfaces

| Component | Port / Exposure | Privilege | Notes |
| --- | --- | --- | --- |
| `frontend` (Nginx) | `127.0.0.1:5173->80` | Non-root not explicitly set | Serves SPA & proxies `/api/` |
| `backend` (Uvicorn) | `127.0.0.1:8000->8000` | **`root`** (`ENT-H03`) | Needs non-root + prod TLS front |
| `worker` (Celery) | Internal `8000/tcp` | **`root`** (`ENT-H03`) | Runs `semgrep` & `git clone` |
| `postgres` (`16-alpine`) | Internal `5432/tcp` only | Standard image | Not exposed on host |
| `redis` (`7-alpine`) | Internal `6379/tcp` only | Standard image | No `requirepass` (internal-only) |
| `zap` (`security` profile) | `127.0.0.1:8080->8080` | Standard image | API key gated; lab profile only |
| `juice-shop`, `webgoat` | `127.0.0.1:3000`, `127.0.0.1:8081` | Standard image | Lab profile only; intentionally vulnerable |

## 4. Client-Side Storage & Secrets Surface
- `localStorage`: `safescope_token`, `safescope_user`, `safescope_demo` (XSS-readable; tracked in `ENT-M04`).
- Subprocess environments: Semgrep & `git clone` receive minimal allowlisted env (verified safe).
- Model artifact: `ml/artifacts/safescope_rf.joblib` loaded via `joblib.load()` from read-only mount (`./ml:/ml:ro`).
