# SafeScope AI

**Real-Time AI-Powered Web Application Security Monitoring Platform**

> **Authorized Testing Only:** SafeScope AI is designed exclusively for source code repositories and web applications that you own or have explicit written authorization to test (such as local instances of OWASP Juice Shop or WebGoat).

## Quick Overview
SafeScope AI combines:
1. **GitHub Webhooks (Phase 5):** Detects push/pull-request events with HMAC-SHA256 signature verification and replay/deduplication protection.
2. **Semgrep SAST (Phase 6):** Runs controlled static analysis on authorized local repositories and normalizes findings.
3. **OWASP ZAP DAST (Phase 7):** Performs ownership-verified dynamic testing (passive-first, optional staging active scans) with SSRF and private-IP guards.
4. **Event Manager (Phase 8):** Orchestrates scan jobs via Celery + Redis (with a synchronous local fallback for Windows development without Docker).
5. **Evidence Correlation Engine (Phase 9):** Rule-based linking of SAST and DAST evidence without automatically marking findings as confirmed vulnerabilities.
6. **Explainable ML Prioritization (Phases 10–11):** Random Forest classification (`likely_valid`, `needs_manual_review`, `likely_false_positive`) paired with SHAP TreeExplainer feature attributions.
7. **Cybersecurity SaaS Dashboard & PDF Reporting (Phases 3, 4, 12):** React + Tailwind CSS + Lucide icons + Recharts backed by FastAPI + SQLAlchemy + PostgreSQL (with optional SQLite local development mode) and ReportLab PDF export.

## Documentation Map
- [Architecture & Diagrams](docs/ARCHITECTURE.md)
- [Research Evaluation Plan (E1–E5)](docs/EVALUATION_PLAN.md)
- [Deployment Guide](docs/DEPLOYMENT_GUIDE.md)
- [IEEE Research Paper Draft](docs/IEEE_PAPER_DRAFT.md)
- [Presentation, Diagrams & Viva Prep](docs/PRESENTATION_AND_VIVA.md)
- [Test Targets Setup (Juice Shop & WebGoat)](test_targets/README.md)

## Quick Start (Local Development)

### 1. Backend (FastAPI)
```powershell
cd "d:\clg project\backend"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --port 8000
```
Open Swagger UI at `http://localhost:8000/docs`.

### 2. Frontend (React + Vite + Tailwind CSS)
```powershell
cd "d:\clg project\frontend"
npm install
npm run dev
```
Open `http://localhost:5173`.

### 3. Full Stack with Docker (PostgreSQL + Redis + Celery + ZAP profile)
```powershell
cd "d:\clg project"
Copy-Item .env.example .env
# Edit .env with strong random passwords/secrets
docker compose up --build
```
To also launch optional local security services (OWASP ZAP & OWASP Juice Shop):
```powershell
docker compose --profile security up -d
```

### 4. Running Automated Tests
```powershell
cd "d:\clg project\backend"
.\.venv\Scripts\pytest -v
```

## Verified Live Stack & Measured Results
- **All 8 Docker services verified live:** PostgreSQL 16, Redis 7, FastAPI + Semgrep `1.190.0`, Celery worker, React/Nginx (`http://127.0.0.1:5173`), OWASP ZAP `2.17.1`, OWASP Juice Shop (`127.0.0.1:3000`), and OWASP WebGoat (`127.0.0.1:8081`).
- **Real dataset:** `499` independently verified findings (`20` Semgrep SAST + `479` unique passive+active ZAP DAST, including active SQLi `zap-40018` at `/rest/products/search`) stored in [ml/datasets/verified_findings.csv](ml/datasets/verified_findings.csv).
- **Root-cause grouping & correlation ablation:** `499` raw alerts → `13` root-cause groups (`97.39%` reduction via `GET /api/v1/findings/grouped`); `SAST #7 (routes/search.ts:23) ↔ DAST #499 (/rest/products/search)` ranked #1 at **`0.85`** across `9,580` evaluated pairs (`100%` precision at `≥ 0.75`).
- **Measured E1–E5 table & chart:** See [docs/EVALUATION_PLAN.md](docs/EVALUATION_PLAN.md), [ml/artifacts/evaluation/evaluation_summary.md](ml/artifacts/evaluation/evaluation_summary.md), and [ml/artifacts/evaluation/e1_e5_prf1.png](ml/artifacts/evaluation/e1_e5_prf1.png).
- **Full engineering & bug-fix log:** [docs/PHASE_NOTES.md](docs/PHASE_NOTES.md).
