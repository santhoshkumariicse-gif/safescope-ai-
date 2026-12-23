import logging
from typing import Any, Dict, List
import numpy as np
from app.models.models import Finding
from app.services.ml_service import FEATURE_NAMES, extract_features, load_model_bundle

logger = logging.getLogger(__name__)


def shap_is_available() -> bool:
    try:
        import shap  # noqa: F401
        return True
    except ImportError:
        return False


def explain_finding(finding: Finding) -> Dict[str, Any]:
    """
    Generate feature-level SHAP TreeExplainer explanations for a Random Forest prediction.
    If no trained RF artifact is present, returns a clearly labelled rule-baseline note.
    Never presents explanations as proof of vulnerability.
    """
    features = extract_features(finding)
    model, meta = load_model_bundle()

    if model is None or not shap_is_available():
        return {
            "finding_id": finding.id,
            "mode": "unavailable_or_baseline",
            "prediction": finding.ml_prediction or "needs_manual_review",
            "confidence": finding.ml_confidence,
            "summary": (
                "No trained Random Forest artifact is loaded yet (or SHAP is unavailable). "
                "Train the model using ml/train_model.py on independently verified findings to enable SHAP attributions."
            ),
            "disclaimer": "Model explanations support triage only and are NOT proof of vulnerability.",
            "contributions": [],
            "features": dict(zip(FEATURE_NAMES, features)),
        }

    import shap

    X = np.array([features], dtype=float)
    # Unwrap sklearn Pipeline so TreeExplainer receives the underlying RandomForestClassifier
    if hasattr(model, "named_steps") and "clf" in model.named_steps:
        imputer = model.named_steps.get("imputer")
        X_eval = imputer.transform(X) if imputer is not None else X
        tree_model = model.named_steps["clf"]
    else:
        X_eval = X
        tree_model = model

    explainer = shap.TreeExplainer(tree_model)
    shap_values = explainer.shap_values(X_eval)
    pred_label = finding.ml_prediction or str(model.predict(X)[0])
    classes = list(getattr(tree_model, "classes_", []))
    class_idx = classes.index(pred_label) if pred_label in classes else 0

    # Handle SHAP output shape variations across scikit-learn / shap versions
    if isinstance(shap_values, list):
        vec = np.asarray(shap_values[class_idx][0], dtype=float)
    elif getattr(shap_values, "ndim", 0) == 3:
        vec = np.asarray(shap_values[0, :, class_idx], dtype=float)
    else:
        vec = np.asarray(shap_values[0], dtype=float)

    contributions: List[Dict[str, Any]] = [
        {"feature": name, "value": round(val, 4), "shap_value": round(float(sv), 5)}
        for name, val, sv in zip(FEATURE_NAMES, features, vec)
    ]
    contributions.sort(key=lambda item: abs(item["shap_value"]), reverse=True)
    top = contributions[:3]
    top_text = ", ".join(
        f"{c['feature']} ({'+' if c['shap_value'] >= 0 else ''}{c['shap_value']:.3f})"
        for c in top
    )
    explanation = {
        "finding_id": finding.id,
        "mode": "shap_tree_explainer",
        "model_version": meta.get("model_version", "rf-trained-v1"),
        "prediction": pred_label,
        "confidence": finding.ml_confidence,
        "summary": f"Top drivers for '{pred_label}': {top_text}.",
        "disclaimer": "Model explanations support triage only and are NOT proof of vulnerability.",
        "contributions": contributions,
    }
    finding.shap_explanation = explanation
    return explanation
