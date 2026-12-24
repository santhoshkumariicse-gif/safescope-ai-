# SafeScope AI – Phase Verification & Issue Resolution Log

This file records what was verified after each phase and every real issue encountered and resolved.

## Phase 1 – Environment Setup
- **Verified Installed:**
  - Python `3.12.10` (`pip 25.0.1`, venv upgraded to `pip 26.3.1`)
  - Node.js LTS `v26.15.1` (`npm 11.21.3`)
  - Git `2.56.1.windows.2` (installed via `Git.MinGit` user scope, no UAC required)
  - VS Code `1.151.1` with extensions: `ms-python.python`, `ms-python.vscode-pylance`, `ms-python.debugpy`, `ms-python.vscode-python-envs`, `dbaeumer.vscode-eslint`, `esbenp.prettier-vscode`, `bradlc.vscode-tailwindcss`.
- **Issues Encountered & Resolved / Pending:**
  1. **Windows PowerShell `npm.ps1` execution policy (`PSSecurityException`):** Resolved by using `npm.cmd` (or optionally running `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`).
  2. **Git for Windows UAC cancelled (`EXIT -1978334964`):** Resolved by installing official user-scope portable `Git.MinGit` via `winget install --id Git.MinGit --exact --scope user`.
  3. **Optional Docker/Semgrep/OWASP ZAP:** Not installed locally yet. Required only when running containerized PostgreSQL, Redis/Celery workers, Semgrep CLI, OWASP ZAP, Juice Shop, and WebGoat.

## Phase 2 – Project Structure & Architecture
- Created 18 modular directories across `frontend/`, `backend/`, `ml/`, `infrastructure/`, `test_targets/`, and `docs/`.
- Added `.gitignore`, `.env.example`, `README.md`, `docs/ARCHITECTURE.md`, and `test_targets/README.md`.

## Phase 3 – React + Tailwind CSS Frontend Dashboard
- Built all 10 dashboard views (Login, Register, Overview, Repositories, Website Monitoring, Vulnerabilities, Scan History, AI & Correlation, Reports, Users & Roles, Settings) with dark cybersecurity theme, Lucide icons, Recharts visualizations, and clearly labelled Preview Mode sample data.
- Verified `npm.cmd install` (194 packages) and `npm.cmd run build` (2100 modules transformed, 0 errors).

## Phase 4–12 – Backend, Integrations, Correlation, ML, SHAP, PDF
- Implemented modular FastAPI backend (34 OpenAPI routes), SQLAlchemy ORM (PostgreSQL + SQLite dev fallback), bcrypt + JWT + RBAC, GitHub HMAC-SHA256 webhook verification & delivery dedup, Semgrep subprocess wrapper with base-dir traversal guard, OWASP ZAP wrapper with SSRF/private-IP/ownership/active-scan gates, Celery + Redis tasks with local sync fallback, rule-based correlation engine (never auto-confirms), ML Random Forest service + pipeline, SHAP `TreeExplainer` service, and ReportLab PDF exporter.
- **Issues Caught & Resolved:**
  1. **`shap.TreeExplainer` Pipeline incompatibility:** Caught before runtime failure; updated `shap_service.py` to unwrap `sklearn.pipeline.Pipeline` (`imputer.transform(X)` -> `TreeExplainer(clf)`). Verified with automated smoke test.
  2. **RFC 2606 email validation in tests:** `email-validator` properly rejects `.local` reserved domains (`422`). Updated test fixtures to `@example.com`.
  3. **`pytest-asyncio` deprecation warning:** Configured `asyncio_default_fixture_loop_scope = function` in `pytest.ini`.
  4. **Local `.env` secrets:** Generated cryptographically random `SECRET_KEY` and `GITHUB_WEBHOOK_SECRET` into gitignored `backend/.env`.

## Phase 13–15 – Evaluation, Deployment & IEEE Paper Docs
- Created honest, unfabricated evaluation template (`docs/EVALUATION_PLAN.md`), reproducible script (`ml/evaluate_experiments.py`), deployment guide + `docker-compose.yml` + Dockerfiles, IEEE draft (`docs/IEEE_PAPER_DRAFT.md`), and viva/demo guide (`docs/PRESENTATION_AND_VIVA.md`).
- Empty ML CSV schema created at `ml/datasets/verified_findings.csv` — ready to be populated with real verified findings from authorized Juice Shop / WebGoat scans.

## Remaining Work Progress (Tasks 1–15)
- **Task 1 – GitHub Auth & Push (COMPLETED):** Verified `refs/heads/main` at `10d8eeb` on `https://github.com/santhoshkumariicse-gif/safescope-ai-` via `git ls-remote origin`. Also fixed MinGit's missing `less` pager error with `git config --global core.pager ""`.
- **Task 2 – Step 2 WSL 2 & Ubuntu (COMPLETED):** Encountered Microsoft Store download error `0x80d03805` with default `wsl --install`; resolved using `--web-download` / `Microsoft.WSL 3.0.5`. Verified `WSL version: 3.0.5.0`, `Kernel: 6.18.58.1-1`, `Default Distribution: Ubuntu`, `Default Version: 2`, `* Ubuntu Running 2`.
- **Task 2 – Step 3–6 Docker Desktop & Compose (COMPLETED):** Docker Desktop `v4.103.0` (`Docker 29.10.2`, `Compose v5.8.1`) installed and running with WSL 2 backend & Ubuntu integration. Passed `hello-world`. Added `.dockerignore` files, added `workspaces/` to `.gitignore`, created gitignored root `.env` with fresh random secrets, and fixed Rollup musl build bug in `frontend/Dockerfile` (`node:22-alpine` → `node:22-slim`).
- **Task 3 – PostgreSQL 16 & Redis 7 (COMPLETED):** Both healthy on internal Docker network (NO public ports exposed). All 10 SQLAlchemy tables created cleanly in PostgreSQL; Redis responded `PONG`; persistent volume `clgproject_pgdata` active.
- **Task 4 – Celery Background Worker (COMPLETED):** Worker `celery@66a3a7ce33ef` connected to `redis://redis:6379/0`, registered `safescope.run_sast_job` and `safescope.run_dast_job`, `inspect ping` returned `pong`.
- **Task 5 – Semgrep SAST Integration (COMPLETED):** Installed Semgrep Community Edition `1.190.0` in an isolated venv (`/opt/semgrep-venv`) inside the backend/worker Docker image to prevent dependency conflicts.
- **Task 6–7 – OWASP ZAP, Juice Shop & WebGoat (COMPLETED):** All 8 containers running on loopback-only host bindings (`postgres`, `redis`, `backend`, `worker`, `frontend`, `zap 2.17.1`, `juice-shop`, `webgoat`). Both lab targets verified `HTTP 200`, ZAP API verified `200 {"version":"2.17.1"}` from Celery worker, and Juice Shop / WebGoat source repos shallow-cloned into gitignored `workspaces/`.
- **Task 8–9 – Real SAST & DAST Scans + Verification (COMPLETED):** Executed real Semgrep `1.190.0` (`p/owasp-top-ten`, metrics off) and OWASP ZAP `2.17.1` passive scans via Celery → PostgreSQL (`217` unique real findings: `20` Semgrep, `197` ZAP with `3` duplicates removed). Verified source lines independently (`17 confirmed`, `147 needs_review`, `53 false_positive`).
  - **Real bugs caught & fixed during live scanning:**
    1. Semgrep `--config auto` fails with `SEMGREP_SEND_METRICS=off` → switched to `--config p/owasp-top-ten`.
    2. Semgrep OSS emits `"lines": "requires login"` → updated `sast_service.py` to read actual local code lines directly.
    3. Semgrep full CWE descriptions vs ZAP `CWE-XX` → extracted canonical `CWE-<number>` in `sast_service.py` and `correlation_engine.py`.
    4. ZAP `zap-10038` CSP Header (`CWE-693`) misclassified as `xss` from prose keywords → prioritized authoritative `CWE-*` map in `normalizers.py` and re-categorized 67 findings.
    5. Celery worker `httpx` INFO log leaked `?apikey=...` → initialized `setup_logging()` in `celery_app.py` and silenced `httpx`/`httpcore` to `WARNING`.
    6. `FindingOut` omitted `repository_id`/`website_id` → added both fields to `schemas.py` for accurate `app_name` grouping in `ml/export_findings_from_api.py`.
    7. `ml/evaluate_experiments.py` depended on `tabulate` via `df.to_markdown()` → replaced with zero-dependency Markdown table writer.
- **Task 10–12 – ML Training, Live Scoring & SHAP XAI (COMPLETED):** Exported 217 real verified findings to `ml/datasets/verified_findings.csv`. Trained `rf-real-v1` using leakage-free `GroupShuffleSplit` (`owasp_juice_shop` train `n=205` → `owasp_webgoat` test `n=12`): RF `macro F1=0.3684`, `PR-AUC=0.3333` vs Rule Baseline `macro F1=0.4783` (honest cross-app shift finding). Live backend loaded model, scored all 217 findings, generated real SHAP `TreeExplainer` attributions, evaluated `3,940` SAST×DAST pairs (`0` matches ≥ 0.45), and exported ReportLab PDF `safescope_report_20261223_092733.pdf`.
- **Task 13–15 – E1–E5 Evaluation & IEEE Paper Update (COMPLETED):** Recorded real metrics in `ml/datasets/experiment_results.csv`, generated `ml/artifacts/evaluation/evaluation_summary.md` & `e1_e5_prf1.png`, and updated `docs/EVALUATION_PLAN.md`, `docs/IEEE_PAPER_DRAFT.md`, and `README.md`.

## Research Upgrade (Active DAST, Correlation Ablation & Root-Cause Grouping)
- **Root-Cause Alert Grouping (`GET /api/v1/findings/grouped`):** Added endpoint + pytest test. Verified live: `499` raw findings → `13` root-cause groups (**`97.39%` alert-fatigue reduction**).
- **Live GitHub HMAC-SHA256 Webhook Test:** Verified live against PostgreSQL (`401` on bad signature, `200 recorded_no_linked_repo` on valid signature, `200 duplicate_ignored` on replay).
- **Controlled Rate-Limited ZAP Active Scan on Isolated Juice Shop:** Detected real runtime **`zap-40018` SQL Injection (`CWE-89`, high, `GET /rest/products/search?q=`, Finding `#499`)** and `zap-90022` Error Disclosure (`4` rows). Total real verified findings grew from `217` → **`499`**. Reset `ZAP_ALLOW_ACTIVE_SCAN=false` and `active_scan_approved=false` afterward. Increased `dast_service.py` HTTP timeout `30s` → `90s` + added benign SPA URL seeding and rate-limiting (`ZAP_MAX_REQUESTS_PER_SECOND`).
- **Real Evidence Correlation Ablation (`9,580` pairs):**
  - `score ≥ 0.45` (category+CWE): `12` pairs (`1` true same-endpoint match, `11` cross-endpoint/cross-app noise → `8.33%` precision).
  - `score ≥ 0.75` (+ route/file token overlap): **`1` exact match** (`SAST #7 routes/search.ts:23 ↔ DAST #499 /rest/products/search`, **`score=0.85`**, `100.0%` precision, kept `unverified`).
- **Retrained `rf-real-v2` (499 real rows):** Held-out cross-app `GroupShuffleSplit` improved honestly from `macro F1 = 0.3684` → **`0.4000`** (`recall_macro 0.2917 → 0.3333`, `PR-AUC 0.3333` vs Rule Baseline `0.4783`). Generated live SHAP attribution for active SQLi `#499` (`likely_valid`, `conf=0.665`, top driver `is_high_risk_category +0.164`) and fresh PDF report `safescope_report_20261224_002345.pdf`.

## Independent Research Evaluation Audit & Fixes (`RESEARCH_AUDIT_REPORT.md`)
- Audited `verified_findings.csv` (`499` rows untouched), `train_model.py`, `correlation_engine.py`, `EVALUATION_PLAN.md`, and `IEEE_PAPER_DRAFT.md` — caught and documented **7 real metric/methodology issues** (silent `NR` exclusion, in-sample `E5` leakage, degenerate `PR-AUC=0.3333`, `98.8%` label-proxy separability, `10/12` cross-app correlation pairs, unit mixing, and non-standard `FPR` label).
- Fixed `ml/train_model.py` to return `pr_auc_macro: null` (`N/A`) when any class has zero test support (archived pre-audit metadata at `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json`).
- Added optional `same_app_only: bool = False` scoping to `correlation_engine.py` and `POST /api/v1/correlations/run`, eliminating all `10` cross-app false pairs while preserving the unscoped ablation baseline.
- Updated `docs/EVALUATION_PLAN.md` and `docs/IEEE_PAPER_DRAFT.md` with transparent Strict vs Known-Label precision, exact unit labels, held-out-only E5 comparison (`Rule Baseline 11/12 > RF 8/12`), and full disclosures.
