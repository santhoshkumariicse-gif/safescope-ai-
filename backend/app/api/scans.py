from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.models.models import Repository, ScanJob, User, Website
from app.schemas.schemas import DASTScanRequest, ScanJobOut
from app.services.event_manager import dispatch_dast_job, dispatch_sast_job

router = APIRouter(prefix="/scans", tags=["Security Scans"])


@router.get("", response_model=list[ScanJobOut])
def list_scans(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.query(ScanJob).order_by(ScanJob.created_at.desc()).all()


@router.post("/sast/{repo_id}", response_model=ScanJobOut)
def trigger_sast_scan(
    repo_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "analyst")),
):
    repo = db.get(Repository, repo_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    return dispatch_sast_job(db, repo, trigger_source="manual")


@router.post("/dast/{website_id}", response_model=ScanJobOut)
def trigger_dast_scan(
    website_id: int,
    payload: DASTScanRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "analyst")),
):
    site = db.get(Website, website_id)
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    return dispatch_dast_job(db, site, mode=payload.mode, trigger_source="manual")
