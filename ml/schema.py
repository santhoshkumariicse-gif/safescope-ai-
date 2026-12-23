FEATURE_COLUMNS = [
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

TARGET_COLUMN = "label"
GROUP_COLUMN = "app_name"

VALID_LABELS = [
    "likely_valid",
    "needs_manual_review",
    "likely_false_positive",
]

CSV_HEADER = [
    "finding_id",
    GROUP_COLUMN,
    "source",
    "category",
    *FEATURE_COLUMNS,
    TARGET_COLUMN,
    "verifier_notes",
]
