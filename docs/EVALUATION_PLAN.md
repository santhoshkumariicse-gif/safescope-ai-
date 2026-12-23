# SafeScope AI – Research Evaluation Plan (Phase 13)

> **Integrity Notice:** No experimental results, datasets, or performance improvements are fabricated in this document. Replace the `[PENDING MEASUREMENT]` cells only after running controlled, reproducible experiments on authorized test applications.

## 1. Controlled Benchmark Targets
- **OWASP Juice Shop** (isolated local Docker instance)
- **OWASP WebGoat** (isolated local Docker instance)
- Optional: your own deliberately seeded test repository containing documented positive and benign patterns.

## 2. Experimental Matrix (E1–E5)

| Experiment | Configuration | Precision | Recall | F1-Score | FPR | Duplicates | Median Scan Duration (s) | Event-to-Alert Latency (s) | ML PR-AUC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| E1 | Semgrep only | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | N/A |
| E2 | OWASP ZAP only | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | N/A |
| E3 | Combined SAST + DAST (uncorrelated) | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | N/A |
| E4 | SAST + DAST + Evidence Correlation | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | N/A |
| E5 | Full SafeScope AI (Correlation + RF + SHAP) | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` |

## 3. Ablation Studies
1. **Correlation signal ablation:** category-only vs category+CWE vs full signal set (category + CWE + route/file overlap + parameter match).
2. **ML splitting verification:** compare grouped app-level split (`GroupShuffleSplit`) against naive random split to verify absence of data leakage.
3. **Class imbalance handling:** `class_weight="balanced"` vs unweighted Random Forest.

## 4. Generating Tables & Charts from Measured Data
Once `ml/datasets/experiment_results.csv` contains real measured runs:
```powershell
cd "d:\clg project\ml"
..\backend\.venv\Scripts\python.exe evaluate_experiments.py --input datasets/experiment_results.csv
```
