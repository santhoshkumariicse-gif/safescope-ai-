# An Event-Driven Evidence-Correlated Framework for Real-Time Web Application Vulnerability Detection Using Hybrid Static-Dynamic Analysis and Explainable Machine Learning

*(IEEE-Style Final-Year Research Paper Draft — Phase 15)*

> **Academic Integrity Notice:** All quantitative performance cells remain `[PENDING MEASUREMENT]` until real experiments are executed using `ml/evaluate_experiments.py` on authorized benchmarks (OWASP Juice Shop, WebGoat). Every reference below should be cross-checked against IEEE Xplore / ACM DL / official publisher pages before final submission.

## Abstract
Modern web applications evolve continuously through frequent commits and pull requests, making point-in-time security audits insufficient. Static Application Security Testing (SAST) tools achieve broad code coverage but miss runtime misconfigurations, whereas Dynamic Application Security Testing (DAST) tools observe HTTP behavior but produce high alert volume and miss unexercised or authenticated code paths. This paper presents **SafeScope AI**, an event-driven, open-source web application security monitoring framework integrating GitHub HMAC-SHA256 webhook ingestion, isolated Semgrep `1.190.0` SAST, ownership-verified OWASP ZAP `2.17.1` DAST, root-cause alert grouping, a rule-based evidence correlation engine, a Random Forest alert-triage classifier, and SHAP `TreeExplainer` attributions. SafeScope AI strictly separates scanner severity, model confidence, and human verification status so scanner agreement or ML output is never misrepresented as proof of exploitability. In controlled evaluation across isolated Docker instances of **OWASP Juice Shop** and **OWASP WebGoat** (`504` raw scanner alerts → `499` deduplicated findings: `20` Semgrep, `479` unique passive+active ZAP; `18` confirmed, `337` needs manual review, `144` informational false positives), root-cause grouping collapsed `499` findings into `13` actionable groups (`97.39%` reduction). Under strict triage precision (`TP / total_alerts`), raw combination (`E3`) yielded `0.0361` precision (`0.1111` excluding `337` indeterminate alerts) and `1.0000` recall across discovered confirmed findings. Across `9,580` unscoped SAST×DAST pairs, `10` of `12` candidate matches at `≥ 0.45` were cross-application noise; enabling same-application scoping (`3,832` pairs) eliminated all cross-app noise, and requiring route/file token overlap (`≥ 0.75`) isolated the single exact match (`routes/search.ts:23` ↔ `GET /rest/products/search`, `CWE-89`, score `0.85`, kept `unverified`). On strictly held-out cross-app ML evaluation (`GroupShuffleSplit`, Juice Shop `n=487` train → WebGoat `n=12` single-class test), Random Forest achieved `8/12` (`66.67%`) recall (`macro F1 = 0.4000`, `PR-AUC = N/A` due to zero-support absent classes) versus `11/12` (`91.67%`, `macro F1 = 0.4783`) for the rule-based baseline, honestly establishing that multi-app, non-proxy labeled datasets are required before claiming ML superiority.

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

Across 8 completed Semgrep scans (`p/owasp-top-ten`, metrics off, median `32.09s`) and OWASP ZAP passive + controlled active scans against isolated local Juice Shop (`484` raw ZAP alerts retrieved), **499 deduplicated findings** (`504` raw) were persisted and independently verified (`18` confirmed vulnerable patterns including active SQLi `#499` on `/rest/products/search`, `337` needing manual review, `144` informational false positives). Root-cause grouping (`GET /api/v1/findings/grouped`) reduced `499` findings to `13` groups (**`97.39%` reduction**); distinct ML feature vectors numbered `30`.

| Experiment (Unit = Deduplicated Findings) | Alerts (`n`) | TP | NR | FP | Strict P `TP/n` | Known-Label P `TP/(TP+FP)` | Recall `TP/18` | Strict F1 | Noise Capture `FP/144` | Median Dur. (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| E1: Semgrep Only | 20 | 17 | 3 | 0 | 0.8500 | 1.0000 | 0.9444 | 0.8947 | 0.0000 | 32.09 |
| E2: ZAP Passive+Active | 479 | 1 | 334 | 144 | 0.0021 | 0.0069 | 0.0556 | 0.0040 | 1.0000 | 11.53 |
| E3: Combined SAST+DAST | 499 | 18 | 337 | 144 | 0.0361 | 0.1111 | 1.0000 | 0.0696 | 1.0000 | 20.93 |

**E4 Correlation Ablation:** Unscoped `≥ 0.45` (`9,580` pairs) returned `12` matches (`10` cross-app WebGoat↔Juice Shop, `1` cross-endpoint, `1` same-endpoint → `8.33%` precision). Same-app scoping (`same_app_only=true`, `3,832` pairs) cut noise to `2` pairs (`50.0%` precision). Requiring route/file token overlap (`≥ 0.75`) isolated **`SAST #7 (routes/search.ts:23) ↔ DAST #499 (/rest/products/search)`** at **`score = 0.85`** (`100.0%` precision, kept `unverified`).

**E5 Strictly Held-Out ML (`GroupShuffleSplit`, Juice Shop `n=487` train → WebGoat `n=12` test, zero in-sample mixing):** Random Forest (`rf-real-v2-audited`) achieved `8/12` (`66.67%`) recall (`macro F1 = 0.4000`, `PR-AUC = N/A` because 2 classes had zero test support). The **rule-based baseline outperformed RF** at `11/12` (`91.67%`, `macro F1 = 0.4783`). Note also that `(source, severity_score, has_cwe)` alone separates `493/499` (`98.8%`) rows deterministically (label-proxy separability limitation). Full audit details are in [RESEARCH_AUDIT_REPORT.md](RESEARCH_AUDIT_REPORT.md).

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
