from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.models.models import AuditLog, Finding, FindingHistory, User
from app.schemas.schemas import FindingOut, FindingUpdateRequest, PaginatedFindingsOut

router = APIRouter(prefix="/findings", tags=["Findings"])


def _build_findings_query(
    db: Session,
    organization_id: int | None,
    severity: Optional[str],
    source: Optional[str],
    category: Optional[str],
    search: Optional[str] = None,
):
    q = db.query(Finding).filter(Finding.organization_id == organization_id)
    if severity:
        q = q.filter(Finding.severity == severity.lower())
    if source:
        q = q.filter(Finding.source == source.lower())
    if category:
        q = q.filter(Finding.category == category.lower())
    if search and search.strip():
        pat = f"%{search.strip()}%"
        q = q.filter(
            or_(
                Finding.title.ilike(pat),
                Finding.category.ilike(pat),
                Finding.file_path.ilike(pat),
                Finding.endpoint.ilike(pat),
                Finding.rule_id.ilike(pat),
                Finding.cwe_id.ilike(pat),
            )
        )
    return q


@router.get("", response_model=list[FindingOut])
def list_findings(
    severity: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: Optional[int] = Query(default=None, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = _build_findings_query(db, current_user.organization_id, severity, source, category, search)
    q = q.order_by(Finding.created_at.desc())
    if offset:
        q = q.offset(offset)
    if limit is not None:
        q = q.limit(limit)
    return q.all()


@router.get("/paginated", response_model=PaginatedFindingsOut)
def list_findings_paginated(
    severity: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = _build_findings_query(db, current_user.organization_id, severity, source, category, search)
    total = q.count()
    items = q.order_by(Finding.created_at.desc()).offset(offset).limit(limit).all()
    return PaginatedFindingsOut(items=items, total=total, limit=limit, offset=offset)


@router.get("/grouped")
def list_findings_grouped(
    source: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Collapse repeated per-URL/per-file alerts by root cause (source, rule_id, category)
    to reduce analyst fatigue while preserving every underlying Finding ID and count.
    """
    q = db.query(Finding).filter(Finding.organization_id == current_user.organization_id)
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
    current_user: User = Depends(get_current_user),
):
    finding = (
        db.query(Finding)
        .filter(Finding.id == finding_id, Finding.organization_id == current_user.organization_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return finding


@router.patch("/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: int,
    payload: FindingUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    finding = (
        db.query(Finding)
        .filter(Finding.id == finding_id, Finding.organization_id == current_user.organization_id)
        .first()
    )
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
        db.add(
            AuditLog(
                organization_id=current_user.organization_id,
                user_id=current_user.id,
                action="finding_verify",
                resource=f"finding:{finding.id}",
                details=f"{old} -> {payload.verification_status}",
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
