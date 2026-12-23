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
