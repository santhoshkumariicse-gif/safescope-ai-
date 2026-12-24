import re
from typing import Any, Dict, List, Tuple
from sqlalchemy.orm import Session
from app.models.models import CorrelatedFinding, Finding
from app.utils.normalizers import extract_endpoint_path

TOKEN_RE = re.compile(r"[a-z0-9]{3,}")


def _tokenize(text: str | None) -> set[str]:
    if not text:
        return set()
    return {t for t in TOKEN_RE.findall(text.lower()) if t not in {"src", "app", "api", "rest", "routes", "index", "com", "http", "https"}}


def compute_correlation(sast: Finding, dast: Finding) -> Tuple[float, List[str], str]:
    """
    Explainable rule-based baseline comparing a Semgrep SAST finding
    with an OWASP ZAP DAST finding.

    IMPORTANT: Never automatically marks a vulnerability as confirmed.
    """
    score = 0.0
    signals: List[str] = []
    notes: List[str] = []

    # 1. Vulnerability category match
    if sast.category == dast.category and sast.category != "other":
        score += 0.45
        signals.append("matching_category")
        notes.append(f"Both scanners report category '{sast.category}'.")

    # 2. CWE match (extract canonical CWE-<number> so Semgrep full descriptions match ZAP IDs)
    s_cwe = re.search(r"CWE-\d+", sast.cwe_id or "", re.I)
    d_cwe = re.search(r"CWE-\d+", dast.cwe_id or "", re.I)
    if s_cwe and d_cwe and s_cwe.group(0).upper() == d_cwe.group(0).upper():
        score += 0.20
        signals.append("matching_cwe")
        notes.append(f"Shared CWE identifier ({s_cwe.group(0).upper()}).")

    # 3. File path / endpoint semantic token overlap
    file_tokens = _tokenize(sast.file_path) | _tokenize(sast.evidence)
    endpoint_tokens = _tokenize(extract_endpoint_path(dast.endpoint))
    overlap = sorted(file_tokens & endpoint_tokens)
    if overlap:
        bonus = min(0.25, 0.10 + 0.05 * len(overlap))
        score += bonus
        signals.append("path_endpoint_overlap")
        notes.append(f"Shared route/file tokens: {', '.join(overlap[:5])}.")

    # 4. Parameter mention in static evidence
    if dast.parameter and len(dast.parameter) >= 2:
        static_blob = f"{sast.evidence or ''} {sast.description or ''}".lower()
        if dast.parameter.lower() in static_blob:
            score += 0.10
            signals.append("parameter_match")
            notes.append(f"Runtime parameter '{dast.parameter}' appears in static evidence.")

    score = round(min(1.0, score), 3)
    rationale = " ".join(notes) if notes else "Insufficient matching evidence signals."
    return score, signals, rationale


def infer_app_key(finding: Finding) -> str | None:
    """Best-effort application key for optional same-app correlation scoping."""
    blob = f"{finding.file_path or ''} {finding.endpoint or ''}".lower()
    if "juice-shop" in blob or "/rest/products/" in blob or "/rest/user/" in blob:
        return "owasp_juice_shop"
    if "webgoat" in blob:
        return "owasp_webgoat"
    if finding.repository_id is not None and finding.website_id is None:
        return f"repo:{finding.repository_id}"
    if finding.website_id is not None:
        return f"site:{finding.website_id}"
    return None


def run_correlation(
    db: Session,
    min_score: float = 0.45,
    same_app_only: bool = True,
    organization_id: int | None = None,
) -> Dict[str, Any]:
    sast_q = db.query(Finding).filter(Finding.source == "semgrep")
    dast_q = db.query(Finding).filter(Finding.source == "owasp_zap")
    if organization_id is not None:
        sast_q = sast_q.filter(Finding.organization_id == organization_id)
        dast_q = dast_q.filter(Finding.organization_id == organization_id)
    sast_findings = sast_q.all()
    dast_findings = dast_q.all()

    created = 0
    evaluated = 0
    skipped_cross_app = 0
    for s in sast_findings:
        for d in dast_findings:
            if same_app_only:
                sk, dk = infer_app_key(s), infer_app_key(d)
                if sk and dk and sk != dk:
                    skipped_cross_app += 1
                    continue
            evaluated += 1
            score, signals, rationale = compute_correlation(s, d)
            if score < min_score:
                continue
            existing = (
                db.query(CorrelatedFinding)
                .filter(
                    CorrelatedFinding.sast_finding_id == s.id,
                    CorrelatedFinding.dast_finding_id == d.id,
                )
                .first()
            )
            if existing:
                existing.correlation_score = score
                existing.matched_signals = signals
                existing.rationale = rationale
            else:
                db.add(
                    CorrelatedFinding(
                        organization_id=organization_id or s.organization_id or d.organization_id,
                        sast_finding_id=s.id,
                        dast_finding_id=d.id,
                        category=s.category if s.category != "other" else d.category,
                        correlation_score=score,
                        matched_signals=signals,
                        rationale=rationale,
                        # Never auto-confirm solely due to scanner agreement
                        verification_status="candidate_match",
                    )
                )
                created += 1

    db.commit()
    return {
        "evaluated_pairs": evaluated,
        "skipped_cross_app": skipped_cross_app,
        "same_app_only": same_app_only,
        "created": created,
        "min_score": min_score,
    }
