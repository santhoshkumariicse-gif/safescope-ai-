# SafeScope AI – Independent Research Evaluation & Metric-Integrity Audit Report

**Audit Date:** 2026-12-24  
**Audited Commit:** `16625ef` (`main`)  
**Audited Files:**
- `ml/datasets/verified_findings.csv` (499 rows, unmodified, 0 missing values)
- `ml/datasets/experiment_results.csv` & `ml/datasets/measured_summary.json`
- `ml/train_model.py` & `ml/evaluate_experiments.py`
- `ml/artifacts/safescope_rf_metadata.json` (`rf-real-v2`)
- `backend/app/services/correlation_engine.py`
- `docs/EVALUATION_PLAN.md` & `docs/IEEE_PAPER_DRAFT.md`

---

## 1. Executive Verdict

**STOP — Do NOT submit the previous E1–E5 table or `PR-AUC = 0.3333` to IEEE without corrections.**

The **software engineering platform works cleanly** (all 8 containers, PostgreSQL, Celery, Semgrep, ZAP, HMAC webhooks, grouping, SHAP, PDF export, and pytest are verified). However, the **independent mathematical audit caught 7 real methodological/metric issues** — 5 high-severity and 2 medium-severity — that an IEEE reviewer or final-year examiner would immediately challenge.

---

## 2. Dataset Integrity Check (Verified Read-Only)
- **Total rows:** `499` (`finding_id` unique: `499/499`, missing values: `0`).
- **Distinct feature vectors:** **`30` out of `499`** (heavy repetition from ZAP per-URL header/info alerts).
- **Exact distribution (`app_name × source × label`):**

| Application | Scanner | `likely_valid` (TP) | `needs_manual_review` (NR) | `likely_false_positive` (FP) | Total |
| --- | --- | ---: | ---: | ---: | ---: |
| `owasp_juice_shop` | `semgrep` | 5 | 3 | 0 | 8 |
| `owasp_juice_shop` | `owasp_zap` | 1 | 334 | 144 | 479 |
| `owasp_webgoat` | `semgrep` | 12 | 0 | 0 | 12 |
| `owasp_webgoat` | `owasp_zap` | 0 | 0 | 0 | 0 |
| **Total** | | **18** | **337** | **144** | **499** |

---

## 3. All 7 Issues Identified

### Issue 1 (HIGH): Silent Exclusion of `needs_manual_review` (`337` rows) from Precision
- **What happened:** Earlier E1–E5 computed `Precision = TP / (TP + FP)`, silently dropping `337` `needs_manual_review` alerts from the denominator.
- **Why examiners flagged it:** For `E3`, reporting `499 alerts`, `TP = 18`, `Recall = 1.0000`, and `Precision = 0.1111` looks contradictory unless you state `18 / (18 + 144) = 0.1111` excludes `337` indeterminate alerts!
- **Independently recomputed side-by-side comparison:**

| Experiment | Alerts (`n`) | TP | NR | FP | Known-Label Precision `TP/(TP+FP)` | Strict Precision `TP/n` | Actionable Rate `(TP+NR)/n` | Recall `TP/18` | Strict F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **E1: Semgrep Only** | 20 | 17 | 3 | 0 | `1.0000` | **`0.8500`** | `1.0000` | `0.9444` | **`0.8947`** |
| **E2: ZAP (Passive+Active)** | 479 | 1 | 334 | 144 | `0.0069` | **`0.0021`** | `0.6994` | `0.0556` | **`0.0040`** |
| **E3: Combined SAST+DAST** | 499 | 18 | 337 | 144 | `0.1111` | **`0.0361`** | `0.7114` | `1.0000` | **`0.0696`** |

*(Recommendation: Report **Strict Precision `TP/n`** as the primary alert-triage metric AND **Known-Label Precision `TP/(TP+FP)`** in a clearly labelled secondary column — never omit `NR`!)*

---

### Issue 2 (HIGH): In-Sample Leakage in `E5` Alert-Queue Metrics
- **What happened:** `E5` ran `rf-real-v2` on **all 499 findings**, which included the **487 Juice Shop training rows**.
- **Exact untruncated confusion matrix (`rf-real-v2`):**

| Split | App | True Label | Pred `likely_false_positive` | Pred `likely_valid` | Pred `needs_manual_review` | Total |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| **TRAIN** | `owasp_juice_shop` | `likely_false_positive` | 144 | 0 | 0 | 144 |
| **TRAIN** | `owasp_juice_shop` | `likely_valid` | 0 | 6 | 0 | 6 |
| **TRAIN** | `owasp_juice_shop` | `needs_manual_review` | 0 | 0 | 337 | 337 |
| **HELD-OUT** | `owasp_webgoat` | `likely_valid` | 0 | **8** | **4** | **12** |

- **Impact:**
  - The reported `E5` `14/14` (`Precision = 1.0000`, `Recall = 0.7778`, `F1 = 0.8750`) mixed **6 memorized training predictions** with **8 held-out test predictions**.
  - **Honest held-out comparison (`owasp_webgoat`, `n=12`):**
    - **Random Forest (`rf-real-v2`):** `8 / 12` (`66.67%` recall on `likely_valid`).
    - **Rule-Based Baseline:** **`11 / 12` (`91.67%` recall on `likely_valid`)** — **beats RF on held-out WebGoat!**
  - *(Note: Precision on held-out WebGoat is trivially `1.0000` for any non-empty `likely_valid` prediction because WebGoat contains zero negative rows.)*

---

### Issue 3 (HIGH): Degenerate `macro PR-AUC = 0.3333` Artifact
- **What happened:** Held-out WebGoat (`n=12`) has **`support = 0`** for `likely_false_positive` and `needs_manual_review`.
- **Actual per-class AP:** `likely_false_positive = NaN` (treated as `0.0`), `likely_valid = 1.0` (trivial on single-class test set), `needs_manual_review = NaN` (treated as `0.0`).
- **Result:** `(0.0 + 1.0 + 0.0) / 3 = 0.3333`.
- **Correction:** Report `PR-AUC = N/A (single-class held-out test set)` until at least one additional multi-class benchmark application is added.

---

### Issue 4 (HIGH): Circular / Label-Proxy Feature Separability (`98.8%`)
- Grouping `(source, severity_score, has_cwe)` alone separates **493 of 499 rows (98.8%)** deterministically:
  - `owasp_zap + sev=0.10 + has_cwe=0` → `144 / 144` `likely_false_positive`
  - `owasp_zap + sev=0.30/0.60 + has_cwe=1` → `334 / 334` `needs_manual_review`
  - `sev=0.85 + has_cwe=1` → `15 / 15` `likely_valid` (`1` ZAP + `14` Semgrep)
  - Only `6` rows (`semgrep + sev=0.60 + has_cwe=1`) overlap (`3 likely_valid`, `3 needs_manual_review`).
- **Meaning (plain English):** Because the verification rubric treated informational header-less alerts as false positives and medium header alerts as manual review, the Random Forest is largely **learning our verification rubric** rather than discovering hidden exploitability cues.
- **Correction:** Explicitly disclose this in Section VIII (Limitations) and avoid claiming generalized vulnerability discovery.

---

### Issue 5 (HIGH): Cross-Application False Pairs in Evidence Correlation (`10 / 12`)
- Out of `12` correlated pairs at `score ≥ 0.45`:
  - **`10` pairs were CROSS-APPLICATION** (`WebGoat Semgrep CWE-89` ↔ `Juice Shop ZAP #499 CWE-89`)!
  - **`1` pair was same-app, cross-endpoint** (`juice-shop/routes/login.ts:34` ↔ `/rest/products/search`, `score=0.65`).
  - **`1` pair was same-app, same-endpoint** (`juice-shop/routes/search.ts:23` ↔ `/rest/products/search`, `score=0.85`, kept `unverified`).
- **Correction:** Add **optional same-application scoping** to `correlation_engine.py` (preserving the unscoped baseline as an explicit ablation row!).

---

### Issue 6 (MEDIUM): Misleading Unit Mixing (`499` Deduplicated Alerts vs `13` Root-Cause Groups vs `30` Feature Vectors)
- Never compare metrics across different units without labeling the unit:
  - **Raw scanner output:** `20` Semgrep + `484` ZAP = `504` raw alerts (before fingerprint dedup).
  - **Deduplicated findings (`Finding` table):** `20` Semgrep + `479` ZAP = **`499` unique findings**.
  - **Root-cause groups (`/api/v1/findings/grouped`):** `8` Semgrep rules + `5` ZAP rules = **`13` root-cause groups** (`97.39%` reduction).
  - **Distinct ML feature vectors:** **`30`** out of `499`.
  - **Correlated pairs:** `9,580` evaluated SAST×DAST pairs (`12` at `≥ 0.45` unscoped, `2` same-app at `≥ 0.45`, `1` same-app same-endpoint at `≥ 0.75`).

---

### Issue 7 (MEDIUM): Non-Standard `false_positive_rate` Definition
- Earlier scripts computed `FP / 144` (fraction of *all* dataset noise alerts captured in that subset — i.e., **noise capture rate** / recall on negative class), NOT standard statistical `FPR = FP / (FP + TN)`.
- **Correction:** Rename that metric explicitly to `noise_capture_rate` (and report `noise_rate_in_alerts = FP / total_alerts`).

---

## 4. Reproducible Audit Commands
```powershell
cd "d:\clg project"
.\backend\.venv\Scripts\python.exe ml\train_model.py --data ml\datasets\verified_findings.csv --version rf-real-v2
```
*(No original dataset rows were modified during this audit. All raw historical artifacts remain preserved.)*

---

## 5. Recommended Next Fixes (Awaiting Confirmation)
1. **Keep `verified_findings.csv` untouched** (make a backup copy before any future expansion).
2. **Add same-app scoping option** to `backend/app/services/correlation_engine.py` (keeping unscoped as an ablation baseline!).
3. **Update `ml/train_model.py`** to set `pr_auc_macro = None` (`N/A`) whenever any class has `support == 0` in `y_test`, and add explicit in-sample vs held-out warnings.
4. **Update `docs/EVALUATION_PLAN.md` and `docs/IEEE_PAPER_DRAFT.md`** with the corrected side-by-side table (**Strict Precision**, **Known-Label Precision**, **Actionable Rate**, **unit-of-analysis labels**, **no degenerate `0.3333` PR-AUC**, **no in-sample E5 leakage**, and **honest Rule Baseline > RF finding**).
5. **Re-run `pytest`**, verify all numbers programmatically, commit, and push to GitHub.
