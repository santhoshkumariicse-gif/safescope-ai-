# SafeScope AI — Machine Learning & Research Evaluation Pipeline

> **Scientific Integrity Rule:** Never fabricate training data, labels, or experimental metrics. Populate `datasets/verified_findings.csv` ONLY from independently verified findings obtained during authorized testing (e.g., OWASP Juice Shop, WebGoat, and your own test repositories).

## 1. Create the Empty Labelled CSV Template
```powershell
cd "d:\clg project\ml"
..\backend\.venv\Scripts\python.exe generate_template_csv.py
```

## 2. Collect & Independently Verify Real Findings
Fill `datasets/verified_findings.csv` using real normalized Semgrep & OWASP ZAP outputs exported from controlled lab scans. Set:
- `app_name`: application identifier (used for **leakage-free grouped splitting** so findings from the same app never leak across train and test!)
- `label`: one of `likely_valid`, `needs_manual_review`, or `likely_false_positive`

## 3. Train Random Forest & Compare Against Rule Baseline
```powershell
..\backend\.venv\Scripts\python.exe train_model.py --data datasets/verified_findings.csv
```
Outputs (only generated from your real supplied CSV):
- `artifacts/safescope_rf.joblib`
- `artifacts/safescope_rf_metadata.json` (includes Precision, Recall, F1, macro PR-AUC, and rule-baseline comparison)

## 4. Phase 13 — Reproducible E1–E5 Evaluation
```powershell
..\backend\.venv\Scripts\python.exe evaluate_experiments.py --input datasets/experiment_results.csv --out-dir artifacts/evaluation
```
Generates Markdown summary tables and PNG charts ONLY from your measured experiment results.
