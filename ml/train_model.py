"""
Train SafeScope AI Random Forest finding-triage classifier on an
independently verified CSV dataset with leakage-free grouped splitting.
Compares against a transparent rule-based baseline.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import label_binarize
from schema import FEATURE_COLUMNS, GROUP_COLUMN, TARGET_COLUMN, VALID_LABELS


def rule_baseline(df: pd.DataFrame) -> np.ndarray:
    preds = []
    for _, row in df.iterrows():
        sev = float(row.get("severity_score", 0.1) or 0.1)
        has_ev = float(row.get("has_evidence", 0.0) or 0.0) >= 0.5
        high_risk = float(row.get("is_high_risk_category", 0.0) or 0.0) >= 0.5
        if sev >= 0.85 and has_ev and high_risk:
            preds.append("likely_valid")
        elif sev <= 0.3 and not has_ev:
            preds.append("likely_false_positive")
        else:
            preds.append("needs_manual_review")
    return np.array(preds)


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_proba=None, classes=None) -> dict:
    metrics = {
        "precision_macro": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "pr_auc_macro": None,
        "pr_auc_note": None,
    }
    if y_proba is not None and classes is not None and len(classes) >= 2:
        y_bin = label_binarize(y_true, classes=classes)
        if y_bin.shape[1] == y_proba.shape[1]:
            supports = y_bin.sum(axis=0)
            if np.all(supports > 0):
                metrics["pr_auc_macro"] = round(
                    float(average_precision_score(y_bin, y_proba, average="macro")),
                    4,
                )
            else:
                missing_classes = [str(c) for c, s in zip(classes, supports) if s == 0]
                metrics["pr_auc_note"] = (
                    f"N/A: test split has 0 support for class(es) {missing_classes}; "
                    "macro PR-AUC omitted to avoid degenerate zero-padded averaging."
                )
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SafeScope AI Random Forest classifier")
    parser.add_argument("--data", required=True, help="Path to independently verified findings CSV")
    parser.add_argument("--out-dir", default=str(Path(__file__).parent / "artifacts"))
    parser.add_argument("--version", default="rf-v1")
    args = parser.parse_args()

    df = pd.read_csv(args.data)
    if df.empty:
        raise SystemExit(
            "Dataset is empty. Populate verified_findings.csv with real verified findings before training."
        )

    missing = [c for c in [*FEATURE_COLUMNS, TARGET_COLUMN, GROUP_COLUMN] if c not in df.columns]
    if missing:
        raise SystemExit(f"Missing required columns: {missing}")

    df = df[df[TARGET_COLUMN].isin(VALID_LABELS)].copy()
    groups = df[GROUP_COLUMN].astype(str)
    if groups.nunique() < 2:
        raise SystemExit(
            "At least 2 distinct apps (app_name) are required for leakage-free grouped train/test splitting."
        )

    X = df[FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce")
    y = df[TARGET_COLUMN].astype(str).to_numpy()

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=42)
    train_idx, test_idx = next(splitter.split(X, y, groups))

    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    pipeline = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            (
                "clf",
                RandomForestClassifier(
                    n_estimators=200,
                    max_depth=10,
                    class_weight="balanced",
                    random_state=42,
                ),
            ),
        ]
    )
    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)
    y_proba = pipeline.predict_proba(X_test)
    classes = list(pipeline.named_steps["clf"].classes_)

    baseline_pred = rule_baseline(X_test)

    rf_metrics = compute_metrics(y_test, y_pred, y_proba=y_proba, classes=classes)
    base_metrics = compute_metrics(y_test, baseline_pred)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / "safescope_rf.joblib"
    meta_path = out_dir / "safescope_rf_metadata.json"

    # Save inner estimator for direct SHAP TreeExplainer compatibility
    joblib.dump(pipeline, model_path)
    metadata = {
        "model_version": args.version,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_source": str(args.data),
        "n_total": int(len(df)),
        "n_train": int(len(train_idx)),
        "n_test": int(len(test_idx)),
        "unique_apps": sorted(groups.unique().tolist()),
        "classes": classes,
        "feature_columns": FEATURE_COLUMNS,
        "random_forest_metrics": rf_metrics,
        "rule_baseline_metrics": base_metrics,
        "classification_report": classification_report(y_test, y_pred, zero_division=0, output_dict=True),
    }
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Saved model to {model_path}")
    print(f"Saved measured metrics to {meta_path}")
    print("Random Forest metrics:", json.dumps(rf_metrics))
    print("Rule Baseline metrics:", json.dumps(base_metrics))


if __name__ == "__main__":
    main()
