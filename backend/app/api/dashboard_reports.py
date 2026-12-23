import os
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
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
    _: User = Depends(get_current_user),
):
    findings = db.query(Finding).all()
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    ml_counts: dict[str, int] = {}
    lifecycle_counts: dict[str, int] = {}

    for f in findings:
        key = (f.severity or "info").capitalize()
        sev_counts[key] = sev_counts.get(key, 0) + 1
        ml_key = f.ml_prediction or "not_scored"
        ml_counts[ml_key] = ml_counts.get(ml_key, 0) + 1
        lc_key = f.lifecycle_status or "open"
        lifecycle_counts[lc_key] = lifecycle_counts.get(lc_key, 0) + 1

    recent_findings = db.query(Finding).order_by(Finding.created_at.desc()).limit(6).all()
    recent_scans = db.query(ScanJob).order_by(ScanJob.created_at.desc()).limit(6).all()

    return {
        "summary": {
            "repositories_count": db.query(Repository).count(),
            "websites_count": db.query(Website).count(),
            "total_findings": len(findings),
            "critical_high_count": sev_counts["Critical"] + sev_counts["High"],
            "correlated_count": db.query(CorrelatedFinding).count(),
            "scans_completed": db.query(ScanJob).filter(ScanJob.status == "completed").count(),
            "verified_count": db.query(Finding).filter(Finding.verification_status == "confirmed").count(),
            "needs_review_count": db.query(Finding).filter(Finding.verification_status.in_(["unverified", "needs_review"])).count(),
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
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.query(Report).order_by(Report.created_at.desc()).all()


@report_router.post("/generate", response_model=ReportOut)
def create_report(
    payload: ReportCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    return generate_pdf_report(db, title=payload.title.strip(), user_id=current_user.id)


@report_router.get("/{report_id}/download")
def download_report(
    report_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    report = db.get(Report, report_id)
    if not report or not os.path.exists(report.file_path):
        raise HTTPException(status_code=404, detail="Report file not found.")
    return FileResponse(report.file_path, media_type="application/pdf", filename=report.file_name)
