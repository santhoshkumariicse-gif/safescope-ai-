from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.models.models import Finding, FindingHistory, User
from app.schemas.schemas import FindingOut, FindingUpdateRequest

router = APIRouter(prefix="/findings", tags=["Findings"])


@router.get("", response_model=list[FindingOut])
def list_findings(
    severity: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(Finding)
    if severity:
        q = q.filter(Finding.severity == severity.lower())
    if source:
        q = q.filter(Finding.source == source.lower())
    if category:
        q = q.filter(Finding.category == category.lower())
    return q.order_by(Finding.created_at.desc()).all()


@router.get("/grouped")
def list_findings_grouped(
    source: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """
    Collapse repeated per-URL/per-file alerts by root cause (source, rule_id, category)
    to reduce analyst fatigue while preserving every underlying Finding ID and count.
    """
    q = db.query(Finding)
    if source:
        q = q.filter(Finding.source == source.lower())
    items = q.order_by(Finding.created_at.desc()).all()

    groups: dict[tuple[str, str, str], dict] = {}
    for f in items:
        key = (f.source, f.rule_id, f.category)
        if key not in groups:
            groups[key] = {
                "source": f.source,
                "rule_id": f.rule_id,
                "category": f.category,
                "cwe_id": f.cwe_id,
                "severity": f.severity,
                "title": f.title,
                "occurrence_count": 0,
                "finding_ids": [],
                "sample_locations": [],
                "verification_statuses": {},
                "ml_predictions": {},
            }
        g = groups[key]
        g["occurrence_count"] += 1
        g["finding_ids"].append(f.id)
        loc = f.file_path or f.endpoint
        if loc and loc not in g["sample_locations"] and len(g["sample_locations"]) < 5:
            g["sample_locations"].append(loc)
        g["verification_statuses"][f.verification_status] = g["verification_statuses"].get(f.verification_status, 0) + 1
        mk = f.ml_prediction or "not_scored"
        g["ml_predictions"][mk] = g["ml_predictions"].get(mk, 0) + 1

    grouped_list = sorted(groups.values(), key=lambda x: x["occurrence_count"], reverse=True)
    raw_total = len(items)
    group_total = len(grouped_list)
    return {
        "raw_findings_count": raw_total,
        "root_cause_groups_count": group_total,
        "reduction_percent": round(((raw_total - group_total) / raw_total) * 100.0, 2) if raw_total else 0.0,
        "groups": grouped_list,
    }


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return finding


@router.patch("/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: int,
    payload: FindingUpdateRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "analyst")),
):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    if payload.verification_status is not None:
        old = finding.verification_status
        finding.verification_status = payload.verification_status
        db.add(
            FindingHistory(
                finding_id=finding.id,
                event_type="verified",
                old_value=old,
                new_value=payload.verification_status,
                notes=payload.notes or "Manual analyst review update.",
            )
        )
    if payload.lifecycle_status is not None:
        old = finding.lifecycle_status
        finding.lifecycle_status = payload.lifecycle_status
        db.add(
            FindingHistory(
                finding_id=finding.id,
                event_type=payload.lifecycle_status,
                old_value=old,
                new_value=payload.lifecycle_status,
                notes=payload.notes or "Lifecycle status updated.",
            )
        )
    db.commit()
    db.refresh(finding)
    return finding
