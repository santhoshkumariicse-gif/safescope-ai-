import logging
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models.models import Repository, ScanJob, Website
from app.services.correlation_engine import run_correlation
from app.services.dast_service import run_zap_scan
from app.services.ml_service import score_finding
from app.services.sast_service import run_semgrep_scan
from app.utils.lifecycle import upsert_finding

logger = logging.getLogger(__name__)


def _finalize_post_scan(db: Session) -> None:
    """After a scan adds findings, run correlation and ML triage safely."""
    try:
        run_correlation(db)
    except Exception:
        db.rollback()
        logger.exception("Post-scan correlation failed")
    try:
        from app.models.models import Finding
        unscored = db.query(Finding).filter(Finding.ml_prediction.is_(None)).all()
        for f in unscored:
            score_finding(f)
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Post-scan ML scoring failed")


def execute_sast_job(db: Session, scan_job_id: int) -> ScanJob:
    job = db.get(ScanJob, scan_job_id)
    if not job or not job.repository_id:
        raise ValueError("Invalid SAST scan job.")
    repo = db.get(Repository, job.repository_id)
    if not repo:
        raise ValueError("Repository not found.")

    start_time = datetime.now(timezone.utc)
    job.status = "running"
    job.started_at = start_time
    repo.last_scan_status = "running"
    db.commit()

    try:
        if not repo.is_authorized:
            raise PermissionError("Repository is not marked as authorized for scanning.")
        if not repo.local_path:
            raise RuntimeError(
                "Repository has no local_path configured. Clone the authorized repo inside SEMGREP_ALLOWED_BASE_DIR and set local_path."
            )
        normalized = run_semgrep_scan(repo.local_path, repository_id=repo.id, scan_job_id=job.id)
        for item in normalized:
            upsert_finding(db, item)
        job.findings_count = len(normalized)
        job.status = "completed"
        repo.last_scan_status = "completed"
        db.commit()
        _finalize_post_scan(db)
    except Exception as exc:
        db.rollback()
        job = db.get(ScanJob, scan_job_id)
        if job:
            repo = db.get(Repository, job.repository_id) if job.repository_id else None
            job.status = "failed"
            job.error_message = str(exc)[:1000]
            if repo:
                repo.last_scan_status = "failed"
    finally:
        if job:
            end_time = datetime.now(timezone.utc)
            job.completed_at = end_time
            job.duration_seconds = round((end_time - start_time).total_seconds(), 3)
            db.commit()
            db.refresh(job)
    return job


def execute_dast_job(db: Session, scan_job_id: int, mode: str = "passive") -> ScanJob:
    job = db.get(ScanJob, scan_job_id)
    if not job or not job.website_id:
        raise ValueError("Invalid DAST scan job.")
    site = db.get(Website, job.website_id)
    if not site:
        raise ValueError("Website not found.")

    start_time = datetime.now(timezone.utc)
    job.status = "running"
    job.started_at = start_time
    site.last_scan_status = "running"
    db.commit()

    try:
        normalized = run_zap_scan(
            target_url=site.url,
            mode=mode,
            website_id=site.id,
            scan_job_id=job.id,
            ownership_verified=site.ownership_verified,
            active_scan_approved=site.active_scan_approved,
        )
        for item in normalized:
            upsert_finding(db, item)
        job.findings_count = len(normalized)
        job.status = "completed"
        site.last_scan_status = "completed"
        db.commit()
        _finalize_post_scan(db)
    except Exception as exc:
        db.rollback()
        job = db.get(ScanJob, scan_job_id)
        if job:
            site = db.get(Website, job.website_id) if job.website_id else None
            job.status = "failed"
            job.error_message = str(exc)[:1000]
            if site:
                site.last_scan_status = "failed"
    finally:
        if job:
            end_time = datetime.now(timezone.utc)
            job.completed_at = end_time
            job.duration_seconds = round((end_time - start_time).total_seconds(), 3)
            db.commit()
            db.refresh(job)
    return job


def dispatch_sast_job(
    db: Session,
    repo: Repository,
    trigger_source: str = "manual",
    dedup_key: str | None = None,
) -> ScanJob:
    if dedup_key:
        existing = (
            db.query(ScanJob)
            .filter(ScanJob.dedup_key == dedup_key, ScanJob.status.in_(["queued", "running", "completed"]))
            .first()
        )
        if existing:
            logger.info("Deduplicated SAST scan for key=%s (existing job #%s)", dedup_key, existing.id)
            return existing

    job = ScanJob(
        scan_type="sast",
        status="queued",
        trigger_source=trigger_source,
        dedup_key=dedup_key,
        repository_id=repo.id,
        target_name=repo.name,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    settings = get_settings()
    if settings.USE_CELERY_WORKERS:
        from app.services.celery_app import run_sast_job_task
        task = run_sast_job_task.delay(job.id)
        job.celery_task_id = task.id
        db.commit()
        db.refresh(job)
        return job

    return execute_sast_job(db, job.id)


def dispatch_dast_job(
    db: Session,
    site: Website,
    mode: str = "passive",
    trigger_source: str = "manual",
) -> ScanJob:
    job = ScanJob(
        scan_type=f"dast_{mode}",
        status="queued",
        trigger_source=trigger_source,
        website_id=site.id,
        target_name=site.name,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    settings = get_settings()
    if settings.USE_CELERY_WORKERS:
        from app.services.celery_app import run_dast_job_task
        task = run_dast_job_task.delay(job.id, mode)
        job.celery_task_id = task.id
        db.commit()
        db.refresh(job)
        return job

    return execute_dast_job(db, job.id, mode=mode)
