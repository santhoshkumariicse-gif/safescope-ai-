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
- **Task 2 – Step 3 Docker Desktop (NEXT):** Install `Docker.DockerDesktop` (`4.103.0`), enable WSL 2 backend & Ubuntu integration, configure balanced RAM for a 15.7 GB host, and verify with `docker info` + `docker run hello-world`.
