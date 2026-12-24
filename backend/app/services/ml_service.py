import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional
import joblib
import numpy as np
from app.core.config import get_settings
from app.models.models import Finding

logger = logging.getLogger(__name__)

FEATURE_NAMES: List[str] = [
    "severity_score",
    "is_dast",
    "is_sast",
    "has_evidence",
    "has_cwe",
    "has_parameter",
    "scanner_conf_score",
    "seen_count",
    "is_high_risk_category",
    "evidence_length_norm",
]

SEVERITY_SCORE = {"info": 0.1, "low": 0.3, "medium": 0.6, "high": 0.85, "critical": 1.0}
CONF_SCORE = {"false_positive": 0.0, "low": 0.25, "medium": 0.6, "high": 0.9}
HIGH_RISK_CATS = {"sql_injection", "xss", "command_injection", "code_injection", "ssrf", "path_traversal", "broken_auth"}


def extract_features(finding: Finding) -> List[float]:
    ev_len = len(finding.evidence or "")
    return [
        SEVERITY_SCORE.get((finding.severity or "info").lower(), 0.1),
        1.0 if finding.source == "owasp_zap" else 0.0,
        1.0 if finding.source == "semgrep" else 0.0,
        1.0 if bool(finding.evidence) else 0.0,
        1.0 if bool(finding.cwe_id) else 0.0,
        1.0 if bool(finding.parameter) else 0.0,
        CONF_SCORE.get((finding.scanner_confidence or "medium").lower(), 0.5),
        float(min(finding.seen_count or 1, 10)),
        1.0 if (finding.category or "") in HIGH_RISK_CATS else 0.0,
        round(min(ev_len / 500.0, 1.0), 4),
    ]


def rule_baseline_predict(finding: Finding) -> tuple[str, float, str]:
    """
    Transparent rule-based baseline used ONLY when no trained Random Forest
    artifact exists yet. Never fabricates ML metrics.
    """
    sev = SEVERITY_SCORE.get((finding.severity or "info").lower(), 0.1)
    has_ev = bool(finding.evidence)
    high_risk = (finding.category or "") in HIGH_RISK_CATS

    if sev >= 0.85 and has_ev and high_risk:
        return "likely_valid", 0.72, "rule-baseline-v1"
    if sev <= 0.3 and not has_ev:
        return "likely_false_positive", 0.60, "rule-baseline-v1"
    return "needs_manual_review", 0.55, "rule-baseline-v1"


_MODEL_CACHE: dict[str, Any] = {"key": None, "model": None, "meta": {}}


def load_model_bundle() -> tuple[Optional[Any], Dict[str, Any]]:
    settings = get_settings()
    model_path = Path(settings.ML_MODEL_PATH)
    meta_path = Path(settings.ML_METADATA_PATH)
    if not model_path.exists():
        _MODEL_CACHE["key"] = None
        _MODEL_CACHE["model"] = None
        _MODEL_CACHE["meta"] = {}
        return None, {}
    try:
        cache_key = (
            str(model_path.resolve()),
            model_path.stat().st_mtime,
            meta_path.stat().st_mtime if meta_path.exists() else None,
        )
        if _MODEL_CACHE["key"] == cache_key and _MODEL_CACHE["model"] is not None:
            return _MODEL_CACHE["model"], _MODEL_CACHE["meta"]

        model = joblib.load(model_path)
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
        expected_n = getattr(model, "n_features_in_", None)
        if expected_n is not None and int(expected_n) != len(FEATURE_NAMES):
            logger.error(
                "ML model feature count mismatch: model expects %s, schema has %s. Falling back to rule baseline.",
                expected_n,
                len(FEATURE_NAMES),
            )
            return None, {}
        _MODEL_CACHE["key"] = cache_key
        _MODEL_CACHE["model"] = model
        _MODEL_CACHE["meta"] = meta
        return model, meta
    except Exception:
        logger.exception("Failed to load ML model from %s", model_path)
        return None, {}


def score_finding(finding: Finding) -> Dict[str, Any]:
    model, meta = load_model_bundle()
    features = extract_features(finding)
    if model is not None:
        X = np.array([features], dtype=float)
        pred = str(model.predict(X)[0])
        proba = model.predict_proba(X)[0]
        conf = float(np.max(proba))
        version = str(meta.get("model_version", "rf-trained-v1"))
        mode = "random_forest"
    else:
        pred, conf, version = rule_baseline_predict(finding)
        mode = "rule_baseline_fallback"

    finding.ml_prediction = pred
    finding.ml_confidence = round(conf, 4)
    finding.ml_model_version = version
    return {
        "prediction": pred,
        "confidence": finding.ml_confidence,
        "model_version": version,
        "mode": mode,
        "features": dict(zip(FEATURE_NAMES, features)),
    }


def score_findings_batch(findings: List[Finding]) -> Dict[str, Any]:
    """
    Score multiple findings in a single vectorized sklearn batch call when a
    trained model is loaded, preserving exact parity with score_finding().
    Falls back cleanly to rule_baseline_predict() when no model is available.
    """
    if not findings:
        return {"scored": 0, "mode": "no_findings"}

    model, meta = load_model_bundle()
    if model is not None:
        X_batch = np.asarray([extract_features(f) for f in findings], dtype=float)
        preds = model.predict(X_batch)
        probas = model.predict_proba(X_batch)
        version = str(meta.get("model_version", "rf-trained-v1"))
        for i, finding in enumerate(findings):
            finding.ml_prediction = str(preds[i])
            finding.ml_confidence = round(float(np.max(probas[i])), 4)
            finding.ml_model_version = version
        return {"scored": len(findings), "mode": "random_forest"}

    for finding in findings:
        pred, conf, version = rule_baseline_predict(finding)
        finding.ml_prediction = pred
        finding.ml_confidence = round(conf, 4)
        finding.ml_model_version = version
    return {"scored": len(findings), "mode": "rule_baseline_fallback"}
