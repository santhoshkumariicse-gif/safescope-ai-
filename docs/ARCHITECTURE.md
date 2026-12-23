# SafeScope AI – Architecture & Folder Guide

## 1. High-Level System Architecture

```mermaid
flowchart TB
    Dev["Developer / Security Analyst"] --> FE["React + Tailwind Dashboard (Vite)"]
    GH["GitHub Push / PR Webhooks"] --> API["FastAPI REST API"]
    FE -->|HTTPS / JWT| API

    subgraph Core["Backend Core & Security Layer"]
        API --> Auth["JWT Auth + RBAC + Audit Logs"]
        API --> Guard["SSRF / Ownership / HMAC Guards"]
        API --> EM["Event Manager (Deduplication + Job Queue)"]
    end

    EM --> Queue["Redis Broker + Celery Workers (or Local Sync Fallback)"]
    Queue --> SAST["Semgrep SAST Worker"]
    Queue --> DAST["OWASP ZAP DAST Worker"]

    SAST --> Norm["Finding Normalizer"]
    DAST --> Norm
    Norm --> Corr["Evidence Correlation Engine (Rule-Based Baseline)"]
    Corr --> ML["Random Forest Classifier (scikit-learn)"]
    ML --> SHAP["SHAP TreeExplainer Service"]

    Auth --> DB[("PostgreSQL (or SQLite local dev)")]
    EM --> DB
    Norm --> DB
    Corr --> DB
    ML --> DB
    API --> PDF["ReportLab PDF Report Generator"]
```

## 2. Event-to-Alert Lifecycle (Sequence Diagram)

```mermaid
sequenceDiagram
    participant GH as GitHub
    participant API as FastAPI Webhook
    participant EM as Event Manager
    participant W as Celery Worker / Runner
    participant S as Semgrep / ZAP
    participant C as Correlation Engine
    participant ML as Random Forest + SHAP
    participant DB as PostgreSQL
    participant UI as React Dashboard

    GH->>API: POST /api/v1/webhooks/github (X-Hub-Signature-256)
    API->>API: Verify HMAC-SHA256 & payload schema
    API->>EM: Submit event with X-GitHub-Delivery ID
    EM->>DB: Check duplicate delivery_id & commit SHA
    alt New valid event
        EM->>DB: Record GitHubEvent + ScanJob (queued)
        EM->>W: Dispatch scan task
        W->>S: Execute isolated SAST / authorized DAST scan
        S-->>W: Raw JSON alerts
        W->>DB: Store normalized Finding records (evidence preserved)
        W->>C: Run rule-based SAST↔DAST correlation
        C->>DB: Store CorrelatedFinding links & score
        W->>ML: Extract features, predict class & SHAP values (if model loaded)
        ML->>DB: Save separate ml_prediction, confidence, shap_explanation
        UI->>API: Poll / refresh scans, findings, correlations
        API-->>UI: Live status, separate severity / confidence / verification
    else Duplicate event
        EM-->>API: 200 OK (ignored as duplicate)
    end
```

## 3. Beginner-Friendly Folder Explanation

| Path | Purpose |
| --- | --- |
| `frontend/` | React user interface built with Vite, Tailwind CSS, Lucide icons, and Recharts. Talks to FastAPI via `src/api/client.js`. |
| `backend/app/core/` | Shared infrastructure: environment configuration (`config.py`), password hashing & JWT (`security.py`), DB engine (`database.py`), structured logging (`logging_config.py`), auth dependencies (`deps.py`). |
| `backend/app/models/` | SQLAlchemy ORM table definitions (Users, Repositories, Websites, GitHubEvents, ScanJobs, Findings, FindingHistory, CorrelatedFindings, Reports, AuditLogs). |
| `backend/app/schemas/` | Pydantic v2 validation schemas ensuring malformed or unsafe inputs are rejected cleanly. |
| `backend/app/api/` | FastAPI route modules (one file per domain area for clarity). |
| `backend/app/services/` | Business logic separated from HTTP routes: GitHub, Semgrep, ZAP, Event Manager, Celery tasks, Evidence Correlation, ML inference, SHAP explainability, PDF reporting. |
| `backend/app/utils/` | Reusable security/normalization helpers: SSRF/private-IP URL validator, scanner normalizers, finding lifecycle status tracker (`open`, `fixed`, `recurring`, `reopened`). |
| `backend/tests/` | Automated pytest unit and integration tests. |
| `ml/` | Standalone reproducible ML pipeline: feature schema, dataset template generator, leakage-free training (`GroupKFold` / grouped split), and E1–E5 research evaluation script. |
| `test_targets/` | Safe documentation for setting up local deliberately vulnerable apps (OWASP Juice Shop / WebGoat). |
| `docs/` | Architecture, evaluation plan, deployment instructions, IEEE paper draft, presentation & viva guide. |

## 4. Key Design Principles
- **Separation of Concerns:** `severity` (scanner impact), `ml_confidence` (model probability), and `verification_status` (human/verified truth) are always stored and displayed separately.
- **No Unverified Auto-Confirmation:** Two scanners agreeing raises a correlation score, never an automatic `confirmed` status.
- **Least Privilege & Secret Safety:** Tokens, DB passwords, webhook secrets, and JWT keys come strictly from environment variables.
- **SSRF Defense:** DAST targets must pass URL scheme, DNS resolution, private/loopback/metadata IP blocking (unless explicitly opted in for isolated local Juice Shop testing), and ownership verification checks.
