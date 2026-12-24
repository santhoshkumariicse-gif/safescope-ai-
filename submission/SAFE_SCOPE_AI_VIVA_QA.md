# SafeScope AI — Final-Year Project Viva Q&A (55 Questions)

> All answers reflect the **actual verified implementation and audited metrics** (`commit c664967`, `docs/RESEARCH_AUDIT_REPORT.md`). Never overstate ML performance or unverified claims during your viva.

---

## Section A: Project Overview, Motivation & Novelty (Q1–Q7)

1. **What is SafeScope AI in one sentence?**
   SafeScope AI is an event-driven, open-source web application security monitoring platform that combines GitHub webhooks, Semgrep SAST, ownership-verified OWASP ZAP DAST, root-cause alert grouping, rule-based evidence correlation, Random Forest triage, and SHAP explanations.
2. **What real-world problem does it solve?**
   Frequent commits introduce bugs faster than manual audits can catch them, while running SAST and DAST separately produces hundreds of duplicate/noisy alerts ("alert fatigue").
3. **Why build SafeScope AI using open-source tools?**
   Open-source tools (FastAPI, React, PostgreSQL, Redis, Celery, Semgrep CE, OWASP ZAP, scikit-learn, SHAP) make the framework reproducible, auditable, and free of proprietary licensing barriers.
4. **What are the core engineering contributions?**
   Replay-protected HMAC webhook ingestion, SSRF-hardened ownership-verified DAST, isolated Semgrep execution, `97.39%` root-cause alert grouping, optional same-app SAST↔DAST correlation, separate tracking of severity/confidence/verification, SHAP `TreeExplainer` integration, and an 8-container Docker lab.
5. **What is the core research contribution?**
   An auditable methodology comparing SAST, DAST, combined outputs, scoped evidence correlation, and ML triage — backed by an independent metric-integrity audit that transparently exposes denominators, leakage risks, and label-proxy limits.
6. **Who are the target users?**
   Three RBAC roles: `admin` (manages users, targets, scans), `analyst` (registers targets, triggers scans, verifies findings, runs ML/correlation, exports PDFs), and `viewer` (read-only access to dashboards, findings, SHAP, and reports).
7. **Does SafeScope AI replace penetration testers?**
   No. It assists developers and security analysts with automated detection, deduplication, and triage — final verification always remains human-in-the-loop.

## Section B: SAST, DAST, Semgrep & OWASP ZAP (Q8–Q16)

8. **What is SAST?**
   Static Application Security Testing analyzes source code without running the application.
9. **What is DAST?**
   Dynamic Application Security Testing tests a running web application over HTTP/HTTPS from the outside.
10. **Why combine SAST and DAST?**
    SAST detects code-level patterns (even behind login walls) while DAST detects runtime behavior and HTTP header misconfigurations (like missing CSP or wildcard CORS) invisible in isolated route files.
11. **Why did we choose Semgrep Community Edition?**
    It is lightweight, fast, supports JavaScript/TypeScript and Java, outputs structured JSON, and allows `SEMGREP_SEND_METRICS=off` with explicit open rulesets (`p/owasp-top-ten`).
12. **How did we prevent Semgrep dependency conflicts inside Docker?**
    We installed Semgrep `1.190.0` in its own isolated virtual environment (`/opt/semgrep-venv`) symlinked to `/usr/local/bin/semgrep`.
13. **What bug did we hit with Semgrep `--config auto`?**
    Semgrep rejects `--config auto` when `SEMGREP_SEND_METRICS=off`. We switched to `--config p/owasp-top-ten` and read local code lines directly when OSS emits `"lines": "requires login"`.
14. **Why did we choose OWASP ZAP?**
    ZAP `2.17.1` is an actively maintained open-source DAST scanner with a REST API supporting passive spidering and optional controlled active scanning.
15. **What is the difference between passive and active DAST scans?**
    Passive scans inspect normal HTTP traffic/headers without altering requests; active scans send probing test requests and must only run on explicitly approved staging/lab targets.
16. **Why did OWASP ZAP return 0 alerts on WebGoat?**
    Because unauthenticated requests redirected to `/WebGoat/login`; without authenticated session setup, the spider could not reach internal lessons.

## Section C: Web Vulnerabilities (Q17–Q22)

17. **What is SQL Injection (CWE-89)?**
    Untrusted input is concatenated directly into a SQL query instead of using parameterized queries/prepared statements (e.g., `routes/search.ts:23` and `routes/login.ts:34` in Juice Shop).
18. **How do you prevent SQL Injection?**
    Use parameterized queries / prepared statements, ORM bound parameters, and strict allowlists for dynamic identifiers like `ORDER BY` columns (as seen missing in WebGoat's `Servers.java:51`).
19. **What is Cross-Site Scripting (XSS, CWE-79)?**
    Untrusted input is rendered in a browser as executable script/HTML rather than escaped text.
20. **Why did we fix `zap-10038` (CSP Header Not Set) from `xss` to `security_misconfig`?**
    Its description mentions "protects against XSS," which tricked a keyword regex. Prioritizing canonical CWE mapping (`CWE-693` → `security_misconfig`) fixed 65 misclassified alerts.
21. **What are Path Traversal (CWE-22/CWE-73) and Open Redirect (CWE-601)?**
    Path traversal accesses files outside an intended directory via crafted paths; open redirect forwards users to an unvalidated external URL.
22. **What is Code Injection (CWE-95)?**
    Evaluating untrusted input as code (e.g., `eval(code)` in Juice Shop `routes/userProfile.ts:65`).

## Section D: Architecture, Event Manager, Docker & Security Controls (Q23–Q32)

23. **How does the event-driven workflow work?**
    GitHub sends a signed webhook → FastAPI validates HMAC-SHA256 & deduplicates `X-GitHub-Delivery` → creates a `ScanJob` in PostgreSQL → dispatches a Celery task via Redis → worker executes Semgrep/ZAP → normalizes, correlates, scores, and persists results.
24. **Why use Celery + Redis instead of running scans inside the HTTP request?**
    Scans take 20–50+ seconds (or minutes for active DAST). Offloading prevents HTTP timeouts, allows retries, isolates worker resources, and tracks job progress asynchronously.
25. **How are findings tracked across repeated scans?**
    Each finding gets a deterministic SHA-256 fingerprint based on source, rule, file/endpoint, line, and parameter. Repeated sightings transition `open` → `recurring`, and resolved findings that reappear transition `fixed` → `reopened`.
26. **How is the platform protected against SSRF?**
    `url_validator.py` enforces `http`/`https`, rejects embedded URL credentials, blocks cloud metadata endpoints (`169.254.169.254`), and resolves DNS to reject private/loopback/link-local IPs unless explicit isolated lab mode is enabled.
27. **How is GitHub webhook spoofing prevented?**
    Constant-time HMAC-SHA256 comparison (`hmac.compare_digest`) against `X-Hub-Signature-256` using a server-side secret from `.env` (verified live: bad signature → `401`, valid → `200`, replay → `duplicate_ignored`).
28. **How is password and API authentication secured?**
    Passwords are hashed with `bcrypt` (12 rounds); sessions use signed JWT bearer tokens with expiration and role-based endpoint guards (`require_roles`).
29. **How did we avoid exposing secrets in logs and Git?**
    `.env`, `backend/.env`, `backend/data/`, `workspaces/`, and `*.joblib` are gitignored; `httpx`/`httpcore` loggers are clamped to `WARNING` in both FastAPI and Celery so `?apikey=` is never printed.
30. **Why are PostgreSQL and Redis missing host port mappings in `docker-compose.yml`?**
    Security best practice: only `backend` and `worker` need database/broker access over the internal Docker bridge network (`clgproject_default`).
31. **What is the role of Nginx in the frontend container?**
    It serves the static built React bundle and reverse-proxies `/api/` requests cleanly to `http://backend:8000/api/`.
32. **Why does `GET /api/v1/findings/grouped` matter?**
    ZAP emits one alert per URL; grouping by `(source, rule_id, category)` collapsed `499` raw findings into **`13` actionable root-cause groups (`97.39%` reduction)** without deleting any underlying evidence.

## Section E: Correlation, ML, SHAP & Audited Metrics (Q33–Q43)

33. **How does the evidence correlation score work?**
    Additive rule-based baseline: matching category (`+0.45`), canonical CWE match (`+0.20`), file/route semantic token overlap (`≤ +0.25`), and runtime parameter match (`+0.10`), capped at `1.0`.
34. **Why did adding `same_app_only=true` improve correlation precision?**
    Unscoped correlation matched 10 WebGoat SAST findings against Juice Shop ZAP `#499` (`8.33%` precision). Same-app scoping eliminated all 10 cross-app pairs (`50.0%` at `≥ 0.45`), and route-token overlap (`≥ 0.75`) isolated the single exact match (`routes/search.ts:23 ↔ /rest/products/search`, score `0.85`, `100.0%` precision).
35. **Why is the `0.85` correlated pair still marked `unverified`?**
    Two scanners agreeing increases review priority, never certainty. Human confirmation prevents false auto-confirmations.
36. **Why separate `severity`, `ml_confidence`, and `verification_status`?**
    Severity describes potential impact; ML confidence describes model probability for triage; verification status records human truth. Merging them hides uncertainty.
37. **Why use Random Forest for tabular alert triage?**
    Random Forests handle mixed binary/continuous features, non-linear splits, class weighting (`balanced`), and exact SHAP `TreeExplainer` attributions without heavy compute.
38. **How do you integrate SHAP with a scikit-learn `Pipeline`?**
    `TreeExplainer` requires a tree estimator, not a `Pipeline`. `shap_service.py` transforms input via `SimpleImputer` first, then passes the inner `RandomForestClassifier` to `shap.TreeExplainer`.
39. **Why did we use `GroupShuffleSplit` by `app_name`?**
    Random splitting leaks repeated alerts from the same app across train and test sets, causing artificially inflated scores. Grouping ensures the model is evaluated on an unseen application.
40. **What is the difference between Strict Precision and Known-Label Precision?**
    Strict Precision divides `TP` by *all* alerts (`TP/n`, e.g., `E3: 18/499 = 0.0361`). Known-Label Precision excludes `needs_manual_review` alerts (`TP/(TP+FP)`, e.g., `E3: 18/162 = 0.1111`). Always report Strict Precision as primary so indeterminate alerts aren't hidden.
41. **What are the five distinct units of analysis in our evaluation?**
    `504` raw scanner alerts → `499` deduplicated findings → `13` root-cause groups → `30` distinct ML feature vectors → `9,580` unscoped SAST×DAST pairs (`3,832` same-app).
42. **What is Noise Capture Rate vs FPR?**
    Our earlier script computed `FP / 144` (fraction of all noise alerts present in a subset), which is a noise capture rate — not standard statistical `FP / (FP + TN)`. We renamed it accurately after the audit.
43. **How do you reproduce the entire project test suite?**
    Run `.\backend\.venv\Scripts\pytest.exe -v` (9 tests covering auth/RBAC, SSRF, ownership, HMAC webhooks, dedup, Semgrep path traversal/normalization, ZAP normalization, correlation scoping, lifecycle, grouping, SHAP unwrapping, and PDF reports).

---

## Difficult Examiner Questions (Honest, Defensible Answers) (Q44–Q55)

44. **Your Rule Baseline beat your Random Forest (`11/12` vs `8/12`). Doesn't that mean your ML failed?**
    No — it means our evaluation was honest and caught real generalization limits! With only 2 benchmark apps and 6 `likely_valid` examples in the Juice Shop training set, a complex ensemble underperformed a clean heuristic on unseen WebGoat. Adding 5–10 diverse apps is required before claiming ML superiority.
45. **Isn't `98.8%` label-proxy separability fatal to your ML model?**
    It is a major limitation that we openly disclose in both `RESEARCH_AUDIT_REPORT.md` and the IEEE paper. Because `(source, severity_score, has_cwe)` largely reflects our verification rubric, the current RF learns that rubric rather than deep exploitability features (such as AST taint depth or reachability). Future work requires independent ground-truth labels and code/runtime context features.
46. **Why did your pre-audit paper show `PR-AUC = 0.3333` and `E5 = 14/14`?**
    Our own independent audit caught both issues: `E5` accidentally mixed 6 memorized Juice Shop training rows with 8 held-out WebGoat rows, and `scikit-learn` computed `(0 + 1 + 0) / 3 = 0.3333` because 2 classes were absent in WebGoat. We fixed `train_model.py` to output `null` (`N/A`), archived the pre-audit metadata transparently, and reported only held-out metrics.
47. **You only tested 2 deliberately vulnerable apps. Does SafeScope AI generalize to real enterprise apps?**
    We cannot claim enterprise generalization from Juice Shop and WebGoat alone. Those apps serve as controlled, legally authorized benchmarks to validate pipeline correctness and measure baseline behavior.
48. **Does SafeScope AI outperform commercial SAST/DAST tools?**
    We make no such claim. We have not benchmarked against commercial scanners on a shared ground-truth corpus.
49. **Why did Semgrep miss WebGoat's XSS, command injection, SSRF, and deserialization lessons?**
    Because we used a single OSS ruleset (`p/owasp-top-ten`) with `SEMGREP_SEND_METRICS=off` rather than full inter-file taint analysis or language-specific commercial rules. That gap is reported honestly in our results.
50. **Why did your active ZAP scan time out on a status poll?**
    Heavy active scanning on an Angular SPA drove CPU contention while the HTTP client timeout was `30s`. We increased the timeout to `90s`, stopped the scan gently after `3,257` requests, ingested all `484` real alerts, and reset active-scan flags back to `false`.
51. **Aren't `194` of `197` passive ZAP alerts just duplicates?**
    Yes — repeated per-URL occurrences of 3 root-cause rules (`zap-10098`, `zap-10038`, `zap-10109`). That exact observation motivated adding `GET /api/v1/findings/grouped`, which cut `499` alerts down to `13` root-cause groups (`97.39%` reduction).
52. **If `routes/search.ts:23` and `GET /rest/products/search` both show `CWE-89` with score `0.85`, why isn't that proof they are the exact same vulnerability?**
    Token similarity and shared CWE strongly suggest a relationship, which is great for analyst prioritization, but proof requires verifying the runtime call graph or reproducing the exact sink under controlled conditions. That is why it stays `unverified`.
53. **Could `SHAP` mislead a beginner analyst into trusting a wrong prediction?**
    Yes — SHAP explains what pushed *the model's* output, not whether the code is truly exploitable. That's why our API and UI attach the explicit disclaimer: *"Model explanations support triage only and are NOT proof of vulnerability."*
54. **Could an attacker abuse SafeScope AI to scan external websites or internal cloud metadata?**
    No by default: URL validation blocks non-HTTP schemes, credentials, `169.254.169.254`, private/loopback IPs; ownership-token verification is mandatory; active scans require both a server env flag (`ZAP_ALLOW_ACTIVE_SCAN=true`) and per-site approval; and production sites cannot enable active scanning.
55. **What is the single most valuable next step if you had 4 more weeks?**
    Add 5–8 additional authorized multi-language benchmark apps with authenticated DAST scanning, root-cause-level ML training (avoiding 479 repeated URL rows), and richer non-proxy features (AST taint depth, sink reachability, endpoint auth status).
