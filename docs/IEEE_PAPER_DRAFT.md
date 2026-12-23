# An Event-Driven Evidence-Correlated Framework for Real-Time Web Application Vulnerability Detection Using Hybrid Static-Dynamic Analysis and Explainable Machine Learning

*(IEEE-Style Final-Year Research Paper Draft — Phase 15)*

> **Academic Integrity Notice:** All quantitative performance cells remain `[PENDING MEASUREMENT]` until real experiments are executed using `ml/evaluate_experiments.py` on authorized benchmarks (OWASP Juice Shop, WebGoat). Every reference below should be cross-checked against IEEE Xplore / ACM DL / official publisher pages before final submission.

## Abstract
Modern web applications evolve continuously through frequent commits and pull requests, making point-in-time security audits insufficient. Static Application Security Testing (SAST) tools achieve broad code coverage but generate false positives without runtime context, whereas Dynamic Application Security Testing (DAST) tools validate runtime behavior but miss unexercised code paths. This paper presents **SafeScope AI**, an event-driven, open-source web application security monitoring framework that integrates GitHub webhook ingestion, isolated Semgrep SAST analysis, ownership-verified OWASP ZAP DAST analysis, a rule-based evidence correlation engine, a Random Forest alert-triage classifier, and SHAP TreeExplainer attributions. SafeScope AI separates scanner severity, model triage confidence, and human verification status so that scanner agreement or ML output is never misrepresented as proof of exploitability. Quantitative evaluation comparing five configurations (E1–E5) on controlled vulnerable applications is left parameterized for measured experimental runs.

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

## VII. Experimental Setup & Results Discussion
- Benchmarks: OWASP Juice Shop and OWASP WebGoat (local isolated Docker instances).
- Comparison Matrix: E1–E5 defined in [EVALUATION_PLAN.md](EVALUATION_PLAN.md).
- Results: `[INSERT MEASURED TABLES & CHARTS FROM ml/artifacts/evaluation/ AFTER RUNNING EXPERIMENTS]`

## VIII. Limitations & Future Work
- **Implemented:** Full-stack dashboard, JWT/RBAC, HMAC webhooks, SSRF guard, Semgrep/ZAP wrappers, Celery/Redis config, correlation baseline, ML training pipeline with grouped split, SHAP API, PDF reports, Docker Compose.
- **Proposed Future Work:** Multi-language AST taint graph mapping for deeper SAST↔DAST linking, cross-repository drift tracking, active learning feedback loop from analyst triage labels, and large-scale multi-app benchmark validation.

## IX. Conclusion
SafeScope AI provides a modular, reproducible, and security-hardened foundation for studying hybrid SAST/DAST evidence correlation and explainable ML triage without overstating automation certainty.

## References (Verify Exact Volume/Pages Before Final Print)
1. S. M. Lundberg and S.-I. Lee, "A Unified Approach to Interpreting Model Predictions," *Advances in Neural Information Processing Systems (NeurIPS)*, vol. 30, 2017. (arXiv:1705.07874)
2. L. Breiman, "Random Forests," *Machine Learning*, vol. 45, no. 1, pp. 5–32, 2001. DOI: `10.1023/A:1010933404324`
3. F. Pedregosa et al., "Scikit-learn: Machine Learning in Python," *Journal of Machine Learning Research*, vol. 12, pp. 2825–2830, 2011.
4. OWASP Foundation, "OWASP Top 10" and "OWASP Zed Attack Proxy (ZAP)" Documentation. Available: https://owasp.org/ and https://www.zaproxy.org/
5. Semgrep Inc., "Semgrep Community Edition Documentation." Available: https://semgrep.dev/docs/
