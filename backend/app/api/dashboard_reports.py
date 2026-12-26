import os
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from app.core.rate_limit import enforce_rate_limit
from fastapi.responses import FileResponse
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.models.models import CorrelatedFinding, Finding, Report, Repository, ScanJob, User, Website
from app.schemas.schemas import ReportCreateRequest, ReportOut
from app.services.report_service import generate_pdf_report

dash_router = APIRouter(prefix="/dashboard", tags=["Dashboard"])
report_router = APIRouter(prefix="/reports", tags=["Reports"])


@dash_router.get("/overview")
def dashboard_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org_id = current_user.organization_id
    # Use SQL GROUP BY aggregates scoped strictly to the caller's organization
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for sev, cnt in (
        db.query(Finding.severity, func.count(Finding.id))
        .filter(Finding.organization_id == org_id)
        .group_by(Finding.severity)
        .all()
    ):
        key = (sev or "info").capitalize()
        sev_counts[key] = sev_counts.get(key, 0) + cnt

    ml_counts: dict[str, int] = {}
    for pred, cnt in (
        db.query(Finding.ml_prediction, func.count(Finding.id))
        .filter(Finding.organization_id == org_id)
        .group_by(Finding.ml_prediction)
        .all()
    ):
        ml_key = pred or "not_scored"
        ml_counts[ml_key] = ml_counts.get(ml_key, 0) + cnt

    lifecycle_counts: dict[str, int] = {}
    for lc, cnt in (
        db.query(Finding.lifecycle_status, func.count(Finding.id))
        .filter(Finding.organization_id == org_id)
        .group_by(Finding.lifecycle_status)
        .all()
    ):
        lc_key = lc or "open"
        lifecycle_counts[lc_key] = lifecycle_counts.get(lc_key, 0) + cnt

    total_findings = sum(sev_counts.values())
    recent_findings = (
        db.query(Finding)
        .filter(Finding.organization_id == org_id)
        .order_by(Finding.created_at.desc())
        .limit(6)
        .all()
    )
    recent_scans = (
        db.query(ScanJob)
        .filter(ScanJob.organization_id == org_id)
        .order_by(ScanJob.created_at.desc())
        .limit(6)
        .all()
    )

    return {
        "summary": {
            "repositories_count": db.query(Repository).filter(Repository.organization_id == org_id).count(),
            "websites_count": db.query(Website).filter(Website.organization_id == org_id).count(),
            "total_findings": total_findings,
            "critical_high_count": sev_counts["Critical"] + sev_counts["High"],
            "correlated_count": db.query(CorrelatedFinding).filter(CorrelatedFinding.organization_id == org_id).count(),
            "scans_completed": db.query(ScanJob).filter(ScanJob.organization_id == org_id, ScanJob.status == "completed").count(),
            "verified_count": db.query(Finding).filter(Finding.organization_id == org_id, Finding.verification_status == "confirmed").count(),
            "needs_review_count": db.query(Finding).filter(Finding.organization_id == org_id, Finding.verification_status.in_(["unverified", "needs_review"])).count(),
        },
        "severity_distribution": [{"name": k, "value": v} for k, v in sev_counts.items()],
        "ml_distribution": [{"name": k, "value": v} for k, v in ml_counts.items()],
        "lifecycle_distribution": [{"name": k, "value": v} for k, v in lifecycle_counts.items()],
        "recent_findings": [
            {
                "id": f.id,
                "title": f.title,
                "source": f.source,
                "category": f.category,
                "severity": f.severity,
                "verification_status": f.verification_status,
                "lifecycle_status": f.lifecycle_status,
                "ml_prediction": f.ml_prediction,
                "ml_confidence": f.ml_confidence,
                "created_at": f.created_at,
            }
            for f in recent_findings
        ],
        "recent_scans": [
            {
                "id": s.id,
                "scan_type": s.scan_type,
                "status": s.status,
                "target_name": s.target_name,
                "findings_count": s.findings_count,
                "duration_seconds": s.duration_seconds,
                "created_at": s.created_at,
            }
            for s in recent_scans
        ],
    }


@report_router.get("", response_model=list[ReportOut])
def list_reports(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(Report)
        .filter(Report.organization_id == current_user.organization_id)
        .order_by(Report.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@report_router.post("/generate", response_model=ReportOut)
def create_report(
    payload: ReportCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    enforce_rate_limit(
        request,
        "report_generate",
        get_settings().REPORT_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
    )
    return generate_pdf_report(
        db,
        title=payload.title.strip(),
        user_id=current_user.id,
        organization_id=current_user.organization_id,
    )


@report_router.get("/{report_id}/download")
def download_report(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    report = (
        db.query(Report)
        .filter(Report.id == report_id, Report.organization_id == current_user.organization_id)
        .first()
    )
    if not report:
        raise HTTPException(status_code=404, detail="Report file not found.")
    reports_dir = Path(get_settings().REPORTS_DIR).resolve()
    target_path = Path(report.file_path).resolve()
    try:
        target_path.relative_to(reports_dir)
    except ValueError:
        raise HTTPException(status_code=403, detail="Report path outside allowed directory.")
    if not target_path.exists():
        raise HTTPException(status_code=404, detail="Report file not found.")
    return FileResponse(str(target_path), media_type="application/pdf", filename=report.file_name)
