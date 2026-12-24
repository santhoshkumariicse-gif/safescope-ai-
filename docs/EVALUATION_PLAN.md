# SafeScope AI – Audited Research Evaluation Results (Phase 13)

> **Audit Status (2026-12-24):** All tables below reflect the **independently audited** calculations documented in [RESEARCH_AUDIT_REPORT.md](RESEARCH_AUDIT_REPORT.md). The original dataset (`ml/datasets/verified_findings.csv`, `n = 499`, `0` missing values) was preserved unmodified, and historical pre-audit metadata is archived at `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json`.

## 1. Units of Analysis (Never Mix Across Tables)
| Unit | Count | Description |
| --- | ---: | --- |
| Raw scanner output | `504` | `20` Semgrep + `484` OWASP ZAP alerts before fingerprint deduplication |
| Deduplicated findings (`Finding` table) | **`499`** | `20` Semgrep + `479` unique ZAP (`18 confirmed`, `337 needs_review`, `144 false_positive`) |
| Root-cause groups (`/api/v1/findings/grouped`) | **`13`** | `8` Semgrep rules + `5` ZAP rules (**`97.39%` reduction** from `499`) |
| Distinct ML feature vectors | **`30`** | Repeated ZAP header/info alerts share identical feature vectors |
| Evaluated SAST×DAST pairs | **`9,580`** | `20 × 479` unscoped baseline (`3,832` same-app Juice Shop pairs when scoped) |

## 2. Scanner Comparison (Audited E1–E3, Unit = Deduplicated Findings, `n = 499`)
| Experiment | Alerts (`n`) | TP | NR | FP | Strict Precision `TP/n` | Known-Label Precision `TP/(TP+FP)`* | Actionable Rate `(TP+NR)/n` | Recall `TP/18`** | Strict F1 | Noise Capture Rate `FP/144`*** | Median Dur. (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **E1: Semgrep Only** | 20 | 17 | 3 | 0 | **`0.8500`** | `1.0000` | `1.0000` | `0.9444` | **`0.8947`** | `0.0000` | `32.09` |
| **E2: OWASP ZAP (Passive+Active)** | 479 | 1 | 334 | 144 | **`0.0021`** | `0.0069` | `0.6994` | `0.0556` | **`0.0040`** | `1.0000` | `11.53` |
| **E3: Combined SAST + DAST** | 499 | 18 | 337 | 144 | **`0.0361`** | `0.1111` | `0.7114` | `1.0000` | **`0.0696`** | `1.0000` | `20.93` |

- *\*Known-Label Precision excludes `needs_manual_review` (`NR`) alerts from the denominator — shown only as a secondary diagnostic so denominators stay transparent.*
- *\*\*Recall denominator is the 18 independently verified confirmed findings discovered in this run (NOT full OWASP benchmark ground-truth recall, since Semgrep missed WebGoat's `xss`, `commandinjection`, `ssrf`, and `deserialization` lessons, and unauthenticated ZAP returned `0` alerts on WebGoat).*
- *\*\*\*Noise Capture Rate (`FP/144`) replaces the earlier mislabeled `FPR` column; true statistical `FP/(FP+TN)` is not directly defined for an open-world alert queue containing indeterminate `NR` items.*

## 3. Evidence Correlation Ablation (E4, Unit = SAST × DAST Pairs)
| Configuration | Pairs Evaluated | Candidate Pairs | True Same-Endpoint Match | Cross-Endpoint / Cross-App Noise | Correlation Precision |
| --- | ---: | ---: | ---: | ---: | ---: |
| Unscoped, `score ≥ 0.45` (baseline) | 9,580 | 12 | 1 | 11 (`10` cross-app, `1` cross-endpoint) | `8.33%` |
| Same-App Scoped, `score ≥ 0.45` (`same_app_only=true`) | 3,832 | 2 | 1 | 1 (`login.ts` vs `/rest/products/search`) | `50.00%` |
| **Same-App Scoped, `score ≥ 0.75` (+ route/file overlap)** | **3,832** | **1** | **1** | **0** | **`100.00%`** |

Top-ranked pair (`id=11`, **`score=0.85`**, `verification_status=unverified` — never auto-confirmed):
- **SAST `#7`:** `juice-shop/routes/search.ts:23` (`CWE-89`, `sql_injection`)
- **DAST `#499`:** `zap-40018` `GET /rest/products/search?q=` (`CWE-89`, `sql_injection`)

## 4. Machine Learning Evaluation (E5, Strictly Held-Out Only — No In-Sample Mixing!)
Train/Test Split: leakage-free `GroupShuffleSplit` by `app_name`:
- **Training set (`owasp_juice_shop`, `n = 487`):** `144 FP`, `6 likely_valid`, `337 NR` *(RF scored `487/487 = 100%` in-sample — NOT reported as model quality!)*
- **Held-out test set (`owasp_webgoat`, `n = 12`):** `12 likely_valid`, **`0 FP`**, **`0 NR`** *(single-class test split)*

| Model | Held-Out `likely_valid` Recall (`n=12`) | Held-Out Macro F1 | Held-Out Macro PR-AUC |
| --- | ---: | ---: | ---: |
| **Random Forest (`rf-real-v2-audited`)** | `8 / 12` (`66.67%`) | `0.4000` | **`N/A`** *(2 classes absent in test split)* |
| **Rule-Based Baseline** | **`11 / 12` (`91.67%`)** | **`0.4783`** | `N/A` |

**Audit Disclosures:**
1. **The rule-based baseline outperformed Random Forest on held-out WebGoat** (`11/12` vs `8/12`). SafeScope AI makes **no claim** that ML outperforms the rule baseline on this 2-app dataset.
2. **Circular/label-proxy separability:** `(source, severity_score, has_cwe)` alone separates `493 / 499` (`98.8%`) rows deterministically because the verification rubric assigned informational alerts without CWEs to `false_positive` and medium header alerts to `needs_manual_review`.
3. Earlier `PR-AUC = 0.3333` was a **degenerate zero-padded average** `(0 + 1 + 0) / 3` and has been fixed in [train_model.py](../ml/train_model.py) to return `null` (`N/A`) when any class has zero test support.
