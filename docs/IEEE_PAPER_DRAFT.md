# An Event-Driven Evidence-Correlated Framework for Real-Time Web Application Vulnerability Detection Using Hybrid Static-Dynamic Analysis and Explainable Machine Learning

*(IEEE-Style Final-Year Research Paper Draft — Phase 15)*

> **Academic Integrity Notice:** All quantitative performance cells remain `[PENDING MEASUREMENT]` until real experiments are executed using `ml/evaluate_experiments.py` on authorized benchmarks (OWASP Juice Shop, WebGoat). Every reference below should be cross-checked against IEEE Xplore / ACM DL / official publisher pages before final submission.

## Abstract
Modern web applications evolve continuously through frequent commits and pull requests, making point-in-time security audits insufficient. Static Application Security Testing (SAST) tools achieve broad code coverage but miss runtime misconfigurations, whereas Dynamic Application Security Testing (DAST) tools observe HTTP behavior but produce high alert volume and miss unexercised or authenticated code paths. This paper presents **SafeScope AI**, an event-driven, open-source web application security monitoring framework integrating GitHub webhook ingestion, isolated Semgrep `1.190.0` SAST, ownership-verified OWASP ZAP `2.17.1` DAST, a rule-based evidence correlation engine, a Random Forest alert-triage classifier, and SHAP `TreeExplainer` attributions. SafeScope AI strictly separates scanner severity, model confidence, and human verification status so scanner agreement or ML output is never misrepresented as proof of exploitability. In controlled evaluation across isolated Docker instances of **OWASP Juice Shop** and **OWASP WebGoat** (`217` real verified findings: `20` Semgrep, `197` unique passive ZAP alerts), raw SAST+DAST combination (`E3`) dropped precision from `1.0000` (SAST alone) to `0.2429` due to `53` informational alerts and `144` header-hardening alerts across `3` distinct rules. Prioritizing with the Random Forest model (`E5`) reduced the alert queue to `12` high-confidence alerts (`Precision = 1.0000`, `F1 = 0.8276`, `Recall = 0.7059` among discovered confirmed findings), while strictly held-out cross-app ML evaluation (`GroupShuffleSplit`, `2` apps) yielded `macro F1 = 0.3684` (`PR-AUC = 0.3333`) versus `0.4783` for the rule-based baseline, honestly revealing cross-application distribution shift as a key limitation requiring larger multi-app datasets.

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

Across 8 completed Semgrep scans (`p/owasp-top-ten`, metrics off, median `41.17s`) and 2 passive OWASP ZAP scans (median `11.53s`), **217 unique real findings** were persisted and independently verified (`17` confirmed vulnerable code patterns, `147` needing manual review, `53` informational false positives).

| Experiment | Alerts | TP | FP | Needs Review | Precision | Recall* | F1-Score* | FPR | Median Dur. (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| E1: Semgrep Only | 20 | 17 | 0 | 3 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 41.17 |
| E2: ZAP Passive Only | 197 | 0 | 53 | 144 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 11.53 |
| E3: Combined SAST+DAST | 217 | 17 | 53 | 147 | 0.2429 | 1.0000 | 0.3908 | 1.0000 | 40.18 |
| E4: + Correlation (`3,940` pairs, `0` ≥ 0.45) | 217 | 17 | 53 | 147 | 0.2429 | 1.0000 | 0.3908 | 1.0000 | 40.18 |
| E5: + RF Prioritization | 12 | 12 | 0 | 0 | 1.0000 | 0.7059 | 0.8276 | 0.0000 | 40.18 |

*\*Denominator is the 17 confirmed findings discovered in this run (not full OWASP ground-truth recall). E4 produced 0 cross-scanner matches because passive ZAP reported only HTTP headers (`CWE-264`, `CWE-693`) and SPA info (`zap-10109`), with no active injection probes. Strictly held-out cross-app ML (`GroupShuffleSplit`, Juice Shop `n=205` train → WebGoat `n=12` test) achieved RF `macro F1 = 0.3684` (`PR-AUC = 0.3333`) vs rule baseline `0.4783`.*

### Representative SHAP `TreeExplainer` Outputs (Triage Aid Only)
- Juice Shop `routes/search.ts:23` (`CWE-89`, SQLi): `likely_valid` (`conf=0.955`) — `is_sast (+0.176)`, `is_dast (+0.158)`, `severity_score (+0.107)`.
- Juice Shop `routes/login.ts:34` (`CWE-89`, SQLi): `likely_valid` (`conf=0.945`) — `is_sast (+0.176)`, `is_dast (+0.157)`, `severity_score (+0.106)`.
- WebGoat `ProfileUploadRetrieval.java:100` (`CWE-22`, Path Traversal): `likely_valid` (`conf=0.525`) — `scanner_conf_score (-0.143)`, `is_sast (+0.135)`, `is_dast (+0.130)`.
- ZAP `zap-10098` (CORS `CWE-264`): `needs_manual_review` (`conf=1.000`) — `severity_score (+0.158)`, `evidence_length_norm (+0.137)`, `is_sast (+0.112)`.
- ZAP `zap-10109` (Modern Web App info): `likely_false_positive` (`conf=1.000`) — `severity_score (+0.224)`, `has_cwe (+0.165)`, `evidence_length_norm (+0.122)`.

See full table and chart in [EVALUATION_PLAN.md](EVALUATION_PLAN.md) and [e1_e5_prf1.png](../ml/artifacts/evaluation/e1_e5_prf1.png).

## VIII. Limitations & Future Work
- **Implemented & Verified:** Full-stack dashboard, PostgreSQL 16 + Redis 7 + Celery workers, JWT/RBAC, HMAC webhooks, SSRF guard, isolated Semgrep `1.190.0`, OWASP ZAP `2.17.1`, rule-based correlation engine, Random Forest + SHAP `TreeExplainer` API, ReportLab PDF export, and 8-container Docker Compose lab.
- **Measured Limitations:** (1) Only 2 benchmark applications (`owasp_juice_shop`, `owasp_webgoat`) caused class-distribution shift in cross-app `GroupShuffleSplit`; (2) passive unauthenticated DAST cannot exercise authenticated WebGoat lessons or confirm injection sinks, explaining `0` SAST↔DAST correlation pairs; (3) Semgrep `p/owasp-top-ten` missed WebGoat's `xss`, `commandinjection`, `ssrf`, and `deserialization` lessons; (4) `194` of `197` ZAP alerts were repeated per-URL occurrences of just `3` root-cause rules.
- **Proposed Future Work:** Authenticated active DAST scans in isolated staging, root-cause alert grouping/deduplication, larger multi-app ground-truth datasets (≥ 5–10 apps), multi-language AST taint graph mapping, and analyst active-learning feedback loops.

## IX. Conclusion
SafeScope AI provides a modular, reproducible, and security-hardened foundation for studying hybrid SAST/DAST evidence correlation and explainable ML triage without overstating automation certainty.

## References (Verify Exact Volume/Pages Before Final Print)
1. S. M. Lundberg and S.-I. Lee, "A Unified Approach to Interpreting Model Predictions," *Advances in Neural Information Processing Systems (NeurIPS)*, vol. 30, 2017. (arXiv:1705.07874)
2. L. Breiman, "Random Forests," *Machine Learning*, vol. 45, no. 1, pp. 5–32, 2001. DOI: `10.1023/A:1010933404324`
3. F. Pedregosa et al., "Scikit-learn: Machine Learning in Python," *Journal of Machine Learning Research*, vol. 12, pp. 2825–2830, 2011.
4. OWASP Foundation, "OWASP Top 10" and "OWASP Zed Attack Proxy (ZAP)" Documentation. Available: https://owasp.org/ and https://www.zaproxy.org/
5. Semgrep Inc., "Semgrep Community Edition Documentation." Available: https://semgrep.dev/docs/
