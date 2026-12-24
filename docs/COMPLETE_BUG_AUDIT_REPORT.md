# SafeScope AI — Complete Codebase Bug Audit & Stabilization Report

**Audit Date:** 2026-12-24 (Final Stabilization Pass)  
**Recovery Tag:** `pre-bug-audit-bd68f64` (branch `main`, baseline commit `bd68f64`)  
**Total Tracked Files Inspected:** `118` (backend, frontend, ML, Docker, Nginx, tests, docs, submission)  
**Protected Research Files:** Unmodified (SHA-256 verified before and after audit — see `FINAL_SYSTEM_VERIFICATION_REPORT.md`).

---

## 1. Overall Audit Summary

| Severity | Discovered | Fixed & Verified | Remaining Unresolved |
| --- | ---: | ---: | ---: |
| **CRITICAL** | 0 | 0 | 0 |
| **HIGH** | 6 | 6 | 0 |
| **MEDIUM** | 7 | 7 | 0 |
| **LOW** | 6 | 6 | 0 |
| **INFORMATIONAL** | 2 | 0 | 2 *(documented future scope)* |
| **Total** | **21** | **19** | **2** |

---

## 2. Detailed Bug Ledger (Reproduced → Root Cause → Fix → Regression Test)

### HIGH Severity (6 Fixed)

1. **`BUG-H01` — ReportLab XML crash / markup injection in PDF report title**
   - **File/Function:** `backend/app/services/report_service.py` → `generate_pdf_report()`
   - **Problem:** User-supplied `title` passed raw to `Paragraph(title, ...)`. Characters like `<`, `>`, `&` crash PDF generation with HTTP 500 or inject ReportLab XML tags.
   - **Fix:** Escaped `title` using `xml.sax.saxutils.escape()`.
   - **Test:** `test_regression_report_xml_escape_and_unique_filenames` (`PASSED`) + live API generated `safescope_report_20261224_041200_c8f1ac.pdf` (`499` findings).

2. **`BUG-H02` — Path traversal gap in Semgrep OSS local snippet reader**
   - **File/Function:** `backend/app/services/sast_service.py` → `normalize_semgrep_output()`
   - **Problem:** When Semgrep OSS returned `"lines": "requires login"`, `Path(file_path)` was read without verifying it resolved inside `SEMGREP_ALLOWED_BASE_DIR`.
   - **Fix:** Enforced `p.resolve().relative_to(base_dir)` before reading local lines.
   - **Test:** `test_regression_semgrep_snippet_blocks_path_traversal` (`PASSED`).

3. **`BUG-H03` — Secret environment variable leakage to Semgrep subprocess**
   - **File/Function:** `backend/app/services/sast_service.py` → `run_semgrep_scan()`
   - **Problem:** `os.environ.copy()` passed `SECRET_KEY`, `DATABASE_URL`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_TOKEN`, and `ZAP_API_KEY` to the Semgrep child process.
   - **Fix:** Passed a minimal allowlisted env (`PATH`, `HOME`, `USER`, `TMPDIR`, `TEMP`, `TMP`, `LANG`, `LC_ALL`, `SYSTEMROOT`, `SEMGREP_SEND_METRICS=off`).
   - **Verification:** Code inspected & `pytest` passed.

4. **`BUG-H04` — Webhook malformed JSON 500 & loose SQL substring repo matching**
   - **File/Function:** `backend/app/api/webhooks.py` → `receive_github_webhook()`
   - **Problem:** `await request.json()` lacked `JSONDecodeError`/dict checks (500 on malformed body); `Repository.github_url.contains(repo_full_name)` matched spoofed/prefix-overlapping repos (e.g., `org/app` matching `org/app-test`); lacked `IntegrityError` catch for concurrent duplicate deliveries.
   - **Fix:** Parsed UTF-8 JSON with `try/except`, enforced `isinstance(payload, dict)`, implemented exact normalized `owner/repo` slug matching (`_extract_repo_slug`), and caught `IntegrityError` as `duplicate_ignored`.
   - **Test:** `test_regression_webhook_malformed_json_and_exact_repo_matching` (`PASSED`).

5. **`BUG-H05` — Missing directory-containment check on PDF report download**
   - **File/Function:** `backend/app/api/dashboard_reports.py` → `download_report()`
   - **Problem:** Served `report.file_path` via `FileResponse` without verifying containment inside `settings.REPORTS_DIR`.
   - **Fix:** Verified `Path(report.file_path).resolve().relative_to(reports_dir)` returning `403` if outside.
   - **Test:** `test_regression_report_download_blocks_outside_reports_dir` (`PASSED`).

6. **`BUG-H06` — Registration race condition & whitespace-only full name**
   - **File/Function:** `backend/app/api/auth.py` → `register()`
   - **Problem:** Concurrent duplicate email registration could throw unhandled `IntegrityError` (500 instead of 409); `"   "` passed `min_length=2`.
   - **Fix:** Added trimmed length check (`400`) and `IntegrityError` rollback → `409 Conflict`.
   - **Test:** `test_regression_auth_whitespace_last_admin_and_repo_url_scheme` (`PASSED`).

---

### MEDIUM Severity (7 Fixed)

7. **`BUG-M01` — Unhandled session corruption / `None` dereference in `event_manager.py`**
   - **Fix:** Added `db.rollback()` inside `_finalize_post_scan()` exception handlers and guarded `if job:` before accessing `job.repository_id`/`job.website_id`.

8. **`BUG-M02` — Last active admin self-demotion lockout (`backend/app/api/users.py`)**
   - **Fix:** Rejected demoting the last active `admin` (`400`).
   - **Test:** `test_regression_auth_whitespace_last_admin_and_repo_url_scheme` (`PASSED`).

9. **`BUG-M03` — Nginx stale Docker DNS `502 Bad Gateway` after backend restart (`frontend/nginx.conf`)**
   - **Reproduced:** Restarting `backend` triggered `502 Bad Gateway` on `http://127.0.0.1:5173/api/v1/health`.
   - **Fix:** Added `resolver 127.0.0.11 valid=10s ipv6=off;` and variable `proxy_pass $backend_upstream`.
   - **Verified Live:** Restarted `backend` without restarting Nginx → `PROXY AFTER BACKEND RESTART: ok`.

10. **`BUG-M04` — Full-table ORM load on `/dashboard/overview` (`backend/app/api/dashboard_reports.py`)**
    - **Fix:** Replaced `db.query(Finding).all()` with SQL `GROUP BY` aggregates.
    - **Measured Live:** `145.7 ms` on 499 findings with constant memory.

11. **`BUG-M05` — PDF filename collision within same second (`backend/app/services/report_service.py`)**
    - **Fix:** Appended `uuid.uuid4().hex[:6]` suffix.
    - **Test:** `test_regression_report_xml_escape_and_unique_filenames` (`PASSED`).

12. **`BUG-M06` — Repeated joblib disk unpickling in `ml_service.py` (performance)**
    - **Fix:** Cached `(model, meta)` by `(resolved_path, mtime, meta_mtime)`.
    - **Measured Live:** `/ml/predict-all` (499 findings) improved from **`~71s` → `7.5s` (`~9.5×` faster)**.

13. **`BUG-M07` — React stale session on `401` (`client.js` & `AuthContext.jsx`) + WebGoat false `unhealthy` Docker status (`docker-compose.yml`)**
    - **Fix:** Dispatched `safescope:unauthorized` event on HTTP 401 so React clears state immediately and redirects to `/login`. Disabled `webgoat` upstream image's broken `curl` healthcheck (which failed 487× due to missing `curl` binary).

---

### LOW Severity (6 Fixed)

14. **Fixed — `frontend/src/index.css`:** Wrapped `.cyber-*` classes in `@layer components` so Tailwind `pl-9`/`pl-10` padding works (fixes Login/Findings icon overlap).
15. **Fixed — `frontend/src/pages/Overview.jsx` & `UI.jsx`:** Reduced Pie `outerRadius` (`88`→`72`) with short labels, darkened Bar hover cursor, and added `whitespace-nowrap` to `StatusBadge`.
16. **Fixed — `frontend/src/pages/Login.jsx` & `AIAnalysis.jsx`:** Added `id`/`htmlFor`/`autoComplete` attributes; added `Same-app only` checkbox on Correlation trigger (default `true`).
17. **Fixed — `backend/app/api/repositories.py` & `config.py`:** Enforced `http`/`https` URL scheme on repos; added `validate_production_secrets()` check when `APP_ENV=production`.
18. **Fixed — Form `id`/`htmlFor`/`name` accessibility attributes (`Repositories.jsx`, `Websites.jsx`, `Users.jsx`):** Added explicit `id`, `name`, and `htmlFor` associations on all Repository and Website registration form inputs/checkboxes/selects, and visually hidden `<label className="sr-only">` + `id`/`name` on each per-row role `<select>` in `Users.jsx`. Checked `Settings.jsx` — it contains only read-only profile/diagnostic display panels and no form inputs. Frontend rebuilt cleanly (`2100 modules transformed`, `0` errors).
19. **Fixed — Vectorized batch prediction in `POST /api/v1/ml/predict-all` (`ml_service.py` & `analysis.py`):** Added `score_findings_batch()` performing a single `model.predict(X_batch)` and `model.predict_proba(X_batch)` call while preserving `rule_baseline_predict()` fallback and exact prediction/confidence/version semantics. Verified by `test_ml_batch_prediction_parity_and_edge_cases` (`16 passed` total) and live 499-finding production-model parity check (`COUNT=499 MISMATCHES=0`, distribution `{'likely_valid': 14, 'needs_manual_review': 341, 'likely_false_positive': 144}`). Live HTTP benchmark improved from `7,495.3 ms` cold / `7,727.4 ms` warm → **`144.3 ms` cold / `70.6 ms` warm_1 / `57.6 ms` warm_2** (in-process: `8,656.0 ms` → `23.3 ms`).

---

### INFORMATIONAL (2 Documented)
20. **`ml/datasets/verified_findings.csv` & ML research limitations:** Preserved strictly untouched per policy (2-app dataset, `98.8%` label-proxy separability, Rule Baseline `11/12` > RF `8/12`, `PR-AUC = N/A`).
21. **Frontend bundle chunk size warning (`746.70 kB` gzip `216.09 kB`):** Standard Recharts bundle size; optional `manualChunks` code-splitting recommended only if hosting on slow connections.
