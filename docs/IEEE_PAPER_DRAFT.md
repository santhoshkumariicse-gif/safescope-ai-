# An Event-Driven Evidence-Correlated Framework for Real-Time Web Application Vulnerability Detection Using Hybrid Static-Dynamic Analysis and Explainable Machine Learning

*(IEEE-Style Final-Year Research Paper Draft — Phase 15)*

> **Academic Integrity Notice:** All quantitative performance cells remain `[PENDING MEASUREMENT]` until real experiments are executed using `ml/evaluate_experiments.py` on authorized benchmarks (OWASP Juice Shop, WebGoat). Every reference below should be cross-checked against IEEE Xplore / ACM DL / official publisher pages before final submission.

## Abstract
Modern web applications evolve continuously through frequent commits and pull requests, making point-in-time security audits insufficient. Static Application Security Testing (SAST) tools achieve broad code coverage but miss runtime misconfigurations, whereas Dynamic Application Security Testing (DAST) tools observe HTTP behavior but produce high alert volume and miss unexercised or authenticated code paths. This paper presents **SafeScope AI**, an event-driven, open-source web application security monitoring framework integrating GitHub HMAC-SHA256 webhook ingestion, isolated Semgrep `1.190.0` SAST, ownership-verified OWASP ZAP `2.17.1` DAST, root-cause alert grouping, a rule-based evidence correlation engine, a Random Forest alert-triage classifier, and SHAP `TreeExplainer` attributions. SafeScope AI strictly separates scanner severity, model confidence, and human verification status so scanner agreement or ML output is never misrepresented as proof of exploitability. In controlled evaluation across isolated Docker instances of **OWASP Juice Shop** and **OWASP WebGoat** (`499` real verified findings: `20` Semgrep, `479` unique passive+active ZAP alerts), root-cause grouping collapsed `499` raw alerts into `13` actionable groups (`97.39%` reduction). Raw SAST+DAST combination (`E3`) dropped precision to `0.1111` due to `144` informational alerts and `334` repeated header/error alerts. Across `9,580` real SAST×DAST pairs, requiring route/file token overlap (`score ≥ 0.75`) improved correlation precision from `8.33%` (`12` pairs at `≥ 0.45`) to `100.0%` (`1` exact match: `routes/search.ts:23` ↔ `GET /rest/products/search`, `CWE-89`, score `0.85`). Prioritizing with `rf-real-v2` (`E5`) reduced the alert queue from `499` to `14` alerts (`Precision = 1.0000`, `Recall = 0.7778`, `F1 = 0.8750`), while strictly held-out cross-app ML evaluation (`GroupShuffleSplit`, `2` apps) yielded `macro F1 = 0.4000` (`PR-AUC = 0.3333`) versus `0.4783` for the rule-based baseline, honestly revealing cross-application distribution shift as a key limitation.

## Index Terms
Web Application Security, DevSecOps, SAST, DAST, Evidence Correlation, Explainable Artificial Intelligence, SHAP, Random Forest, Event-Driven Architecture.

## I. Introduction
*(Motivation: rapid CI/CD velocity, alert fatigue from isolated scanners, need for transparent human-in-the-loop prioritization.)*

## II. Related Work
- Hybrid static-dynamic vulnerability detection frameworks.
- Alert prioritization and false-positive reduction using supervised machine learning.
- Post-hoc explainability in cybersecurity using Shapley Additive Explanations (SHAP).

## III. Research Gap
Existing open-source tools rarely unify: (1) replay-protected GitHub event orchestration, (2) SSRF-safe ownership-verified DAST, (3) explainable rule-based SAST↔DAST evidence correlation without auto-confirmation bias, and (4) leakage-free ML triage with SHAP explanations in a single auditable dashboard.

## IV. Proposed Architecture
Implemented architecture (see [ARCHITECTURE.md](ARCHITECTURE.md)): React + Tailwind dashboard, FastAPI REST API, PostgreSQL ORM store, Redis + Celery worker orchestration (with local synchronous fallback), Semgrep Community Edition, OWASP ZAP REST API, rule-based correlation engine, scikit-learn Random Forest pipeline, SHAP TreeExplainer, and ReportLab PDF exporter.

## V. Methodology & Evidence Correlation
- Webhook HMAC-SHA256 verification and delivery deduplication.
- Fingerprint-based finding lifecycle tracking (`open` → `recurring` → `fixed` → `reopened`).
- Rule-based evidence correlation score combining matching category (0.45), matching CWE (0.20), file/route token overlap (up to 0.25), and parameter match (0.10), capped at 1.0 and keeping `verification_status="unverified"`.

## VI. Machine Learning Approach
- Three-class triage target: `likely_valid`, `needs_manual_review`, `likely_false_positive`.
- Ten interpretable features extracted per finding (severity, scanner source flags, evidence presence/length, CWE presence, parameter presence, scanner confidence, recurrence count, high-risk category flag).
- Leakage-free `GroupShuffleSplit` grouped by `app_name`, median imputation, `class_weight="balanced"`, evaluated against a transparent rule-based baseline using macro Precision, Recall, F1, and PR-AUC.

## VII. Experimental Setup & Measured Results
Experiments were executed on Windows 10 Home (`15.7 GB` RAM, Intel Core i5-1334U) using Docker Desktop (`29.10.2`, WSL 2 backend) with 8 loopback-isolated containers: PostgreSQL 16, Redis 7, FastAPI + isolated Semgrep `1.190.0`, Celery worker, React/Nginx frontend, OWASP ZAP `2.17.1`, **OWASP Juice Shop**, and **OWASP WebGoat**.

Across 8 completed Semgrep scans (`p/owasp-top-ten`, metrics off, median `32.09s`) and OWASP ZAP passive + controlled active scans against isolated local Juice Shop (active scan stopped gently after `3,257` requests, `484` total alerts retrieved), **499 unique real findings** were persisted and independently verified (`18` confirmed vulnerable patterns including active SQLi `#499` on `/rest/products/search`, `337` needing manual review, `144` informational false positives). Root-cause grouping (`GET /api/v1/findings/grouped`) reduced `499` raw alerts to `13` groups (**`97.39%` reduction**).

| Experiment | Alerts | TP | FP | Needs Review | Precision | Recall* | F1-Score* | FPR | Median Dur. (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| E1: Semgrep Only | 20 | 17 | 0 | 3 | 1.0000 | 0.9444 | 0.9714 | 0.0000 | 32.09 |
| E2: ZAP Passive+Active | 479 | 1 | 144 | 334 | 0.0069 | 0.0556 | 0.0123 | 1.0000 | 11.53 |
| E3: Combined SAST+DAST | 499 | 18 | 144 | 337 | 0.1111 | 1.0000 | 0.2000 | 1.0000 | 20.93 |
| E4: + Correlation (`9,580` pairs) | 499 | 18 | 144 | 337 | 0.1111 | 1.0000 | 0.2000 | 1.0000 | 20.93 |
| E5: + RF v2 Prioritization | 14 | 14 | 0 | 0 | 1.0000 | 0.7778 | 0.8750 | 0.0000 | 20.93 |

*\*Denominator is the 18 confirmed findings discovered across both scanners in this run. Correlation ablation: category+CWE only (`score ≥ 0.45`) produced `12` pairs (`1` true same-endpoint match, `11` cross-endpoint/cross-app matches → `8.33%` precision); adding route/file token overlap (`score ≥ 0.75`) isolated the single exact match **`SAST #7 (routes/search.ts:23) ↔ DAST #499 (/rest/products/search)`** at **`score = 0.85`** (`100.0%` precision, kept `unverified`). Strictly held-out cross-app ML (`GroupShuffleSplit`, Juice Shop `n=487` train → WebGoat `n=12` test) achieved `rf-real-v2` `macro F1 = 0.4000` (`PR-AUC = 0.3333`) vs rule baseline `0.4783`.*

### Representative SHAP `TreeExplainer` Outputs (`rf-real-v2`, Triage Aid Only)
- Juice Shop Active SQLi `#499` (`zap-40018`, `CWE-89`, `/rest/products/search`): `likely_valid` (`conf=0.665`) — `is_high_risk_category (+0.164)`, `severity_score (+0.137)`, `is_sast (-0.057)`.
- Juice Shop Static SQLi `#7` (`routes/search.ts:23`, `CWE-89`): `likely_valid` (`conf=0.965`) — `severity_score (+0.155)`, `is_sast (+0.141)`, `is_dast (+0.108)`.
- Juice Shop Static SQLi `#4` (`routes/login.ts:34`, `CWE-89`): `likely_valid` (`conf=0.950`) — `severity_score (+0.154)`, `is_sast (+0.145)`, `is_dast (+0.108)`.
- ZAP `zap-10098` (CORS `CWE-264`): `needs_manual_review` (`conf=1.000`) — `severity_score (+0.187)`, `evidence_length_norm (+0.129)`, `has_cwe (+0.097)`.
- ZAP `zap-10109` (Modern Web App info): `likely_false_positive` (`conf=1.000`) — `severity_score (+0.259)`, `has_cwe (+0.194)`, `evidence_length_norm (+0.108)`.

See full table, ablation study, and chart in [EVALUATION_PLAN.md](EVALUATION_PLAN.md) and [e1_e5_prf1.png](../ml/artifacts/evaluation/e1_e5_prf1.png).

## VIII. Limitations & Future Work
- **Implemented & Verified:** Full-stack dashboard, PostgreSQL 16 + Redis 7 + Celery workers, JWT/RBAC, HMAC-SHA256 webhooks (verified `401`/`200`/`duplicate_ignored` live), SSRF guard, isolated Semgrep `1.190.0`, OWASP ZAP `2.17.1` (passive + controlled active), root-cause grouping (`97.39%` reduction), rule-based correlation engine, Random Forest + SHAP `TreeExplainer` API, ReportLab PDF export, and 8-container Docker Compose lab.
- **Measured Limitations:** (1) Only 2 benchmark applications (`owasp_juice_shop`, `owasp_webgoat`) caused class-distribution shift in cross-app `GroupShuffleSplit`; (2) unauthenticated DAST cannot exercise authenticated WebGoat lessons; (3) Semgrep `p/owasp-top-ten` missed WebGoat's `xss`, `commandinjection`, `ssrf`, and `deserialization` lessons; (4) correlation should enforce same-application scoping so cross-app category matches do not appear alongside true same-endpoint pairs; (5) `dast_service.py` active scans can exceed default timeouts on heavy SPAs (HTTP client timeout increased from `30s` to `90s`).
- **Proposed Future Work:** Same-app scoping in correlation engine, authenticated active DAST in isolated staging, larger multi-app ground-truth datasets (≥ 5–10 apps), multi-language AST taint graph mapping, and analyst active-learning feedback loops.

## IX. Conclusion
SafeScope AI provides a modular, reproducible, and security-hardened foundation for studying hybrid SAST/DAST evidence correlation and explainable ML triage without overstating automation certainty.

## References (Verify Exact Volume/Pages Before Final Print)
1. S. M. Lundberg and S.-I. Lee, "A Unified Approach to Interpreting Model Predictions," *Advances in Neural Information Processing Systems (NeurIPS)*, vol. 30, 2017. (arXiv:1705.07874)
2. L. Breiman, "Random Forests," *Machine Learning*, vol. 45, no. 1, pp. 5–32, 2001. DOI: `10.1023/A:1010933404324`
3. F. Pedregosa et al., "Scikit-learn: Machine Learning in Python," *Journal of Machine Learning Research*, vol. 12, pp. 2825–2830, 2011.
4. OWASP Foundation, "OWASP Top 10" and "OWASP Zed Attack Proxy (ZAP)" Documentation. Available: https://owasp.org/ and https://www.zaproxy.org/
5. Semgrep Inc., "Semgrep Community Edition Documentation." Available: https://semgrep.dev/docs/
