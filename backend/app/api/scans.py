from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.core.rate_limit import enforce_rate_limit
from app.models.models import AuditLog, Repository, ScanJob, User, Website
from app.schemas.schemas import DASTScanRequest, ScanJobOut
from app.services.event_manager import dispatch_dast_job, dispatch_sast_job, recover_stale_jobs

router = APIRouter(prefix="/scans", tags=["Security Scans"])


@router.get("", response_model=list[ScanJobOut])
def list_scans(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(ScanJob)
        .filter(ScanJob.organization_id == current_user.organization_id)
        .order_by(ScanJob.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.get("/{job_id}", response_model=ScanJobOut)
def get_scan(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    job = (
        db.query(ScanJob)
        .filter(ScanJob.id == job_id, ScanJob.organization_id == current_user.organization_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    return job


@router.post("/sast/{repo_id}", response_model=ScanJobOut)
def trigger_sast_scan(
    repo_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    enforce_rate_limit(
        request,
        "scan_trigger",
        get_settings().SCAN_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
    )
    repo = (
        db.query(Repository)
        .filter(Repository.id == repo_id, Repository.organization_id == current_user.organization_id)
        .first()
    )
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    try:
        return dispatch_sast_job(db, repo, trigger_source="manual")
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc))


@router.post("/dast/{website_id}", response_model=ScanJobOut)
def trigger_dast_scan(
    website_id: int,
    payload: DASTScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    enforce_rate_limit(
        request,
        "scan_trigger",
        get_settings().SCAN_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
    )
    site = (
        db.query(Website)
        .filter(Website.id == website_id, Website.organization_id == current_user.organization_id)
        .first()
    )
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    try:
        return dispatch_dast_job(db, site, mode=payload.mode, trigger_source="manual")
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc))


@router.post("/{job_id}/cancel", response_model=ScanJobOut)
def cancel_scan(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    job = (
        db.query(ScanJob)
        .filter(ScanJob.id == job_id, ScanJob.organization_id == current_user.organization_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    if job.status in {"completed", "failed", "cancelled"}:
        raise HTTPException(status_code=400, detail=f"Scan job #{job.id} is already {job.status}.")
    job.cancel_requested = True
    if job.status == "queued":
        job.status = "cancelled"
        job.completed_at = datetime.now(timezone.utc)
        job.error_message = "Cancelled by user before execution."
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="scan_cancel",
            resource=f"scan:{job.id}",
            details=f"status={job.status}",
        )
    )
    db.commit()
    db.refresh(job)
    return job


@router.post("/recover-stale")
def recover_stale_scan_jobs(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin")),
):
    count = recover_stale_jobs(db)
    return {"recovered_jobs": count}
