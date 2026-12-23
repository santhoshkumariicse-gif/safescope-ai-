# SafeScope AI – Presentation Slides, Demo Script & Viva Q&A (Phase 15)

## 1. Suggested Slide Outline (12 Slides)
1. Title, Team, Supervisor & Objective
2. Problem Statement: Alert Fatigue in Modern Web Security
3. Literature Review & Research Gap
4. SafeScope AI High-Level Architecture (Mermaid diagram from `ARCHITECTURE.md`)
5. Security Engineering Controls (JWT/RBAC, HMAC-SHA256, SSRF Guard, Ownership Verification)
6. GitHub Webhook & Event-Driven Orchestration (Celery + Redis)
7. Hybrid Scanning: Semgrep SAST + OWASP ZAP DAST
8. Explainable Rule-Based Evidence Correlation Engine
9. Random Forest Triage Model & SHAP TreeExplainer
10. Live Dashboard Demo Screenshots (Real DB vs Clearly Labelled Preview)
11. Experimental Methodology (E1–E5) & Measured Results *(insert real charts only!)*
12. Limitations, Future Work & Conclusion

## 2. Live Demonstration Script (5–7 Minutes)
1. Show `docker compose up` (or FastAPI Swagger UI at `/docs` + React dashboard at `:5173`).
2. Register the first user (becomes `admin`) and show RBAC protection.
3. Add an authorized local repository and an authorized staging website (demonstrate SSRF blocking of `169.254.169.254` or `10.0.0.1`).
4. Trigger a GitHub webhook simulation with HMAC-SHA256 signature (show `401` on invalid signature, `200` on valid, and `duplicate_ignored` on replay).
5. Show normalized findings keeping `severity`, `ml_confidence`, and `verification_status` separate.
6. Run Evidence Correlation and inspect a correlated pair (`unverified` — never auto-confirmed).
7. Run ML scoring + inspect SHAP contribution breakdown.
8. Generate and download a ReportLab PDF report.

## 3. UML Use-Case Summary
```mermaid
flowchart LR
    Admin["Admin"] --> UC1["Manage Users & RBAC"]
    Admin --> UC2["Register Repos & Websites"]
    Analyst["Security Analyst"] --> UC2
    Analyst --> UC3["Trigger SAST / DAST Scans"]
    Analyst --> UC4["Review Findings & Correlation"]
    Analyst --> UC5["Inspect ML & SHAP Explanations"]
    Analyst --> UC6["Generate PDF Reports"]
    Viewer["Viewer"] --> UC6
    GitHub["GitHub Webhooks"] --> UC7["Push / PR Event Ingestion"]
```

## 4. Likely Viva Questions & Crisp Answers
- **Q1: Why combine SAST and DAST instead of using one?**
  SAST inspects source code broadly without running the app; DAST observes real HTTP behavior at runtime. Combining them improves coverage and supplies complementary evidence.
- **Q2: Why don't you automatically confirm a finding when Semgrep and ZAP agree?**
  Category overlap alone can still be coincidental (e.g., two unrelated endpoints with similar warnings). Keeping `verification_status` separate preserves analyst accountability and avoids inflated true-positive claims.
- **Q3: How do you prevent data leakage in your ML model?**
  We split train and test sets with `GroupShuffleSplit` grouped by `app_name`, so findings from the same application never appear in both sets.
- **Q4: How do you protect against SSRF in DAST scanning?**
  We restrict schemes to `http`/`https`, reject embedded credentials, block cloud metadata endpoints, resolve hostnames to reject loopback/private/link-local IPs unless isolated local lab mode is explicitly enabled, and require ownership verification.
- **Q5: Why use SHAP with Random Forest?**
  SHAP computes consistent local feature attributions (via `TreeExplainer`), helping analysts see which factors pushed a triage prediction toward `likely_valid` or `likely_false_positive` without claiming proof of exploitability.
