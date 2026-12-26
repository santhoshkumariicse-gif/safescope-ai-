import logging
import shutil
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models.models import Finding, Repository, ScanJob, Website
from app.services.correlation_engine import run_correlation
from app.services.dast_service import run_zap_scan
from app.services.ml_service import score_findings_batch
from app.services.sast_service import clone_repo_temporarily, run_semgrep_scan
from app.utils.lifecycle import upsert_finding

logger = logging.getLogger(__name__)


def recover_stale_jobs(db: Session, max_age_minutes: int | None = None) -> int:
    """Mark scan jobs stuck in 'running' past the configured timeout as 'failed'."""
    settings = get_settings()
    age = max_age_minutes if max_age_minutes is not None else settings.STALE_SCAN_MINUTES
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=max(1, age))
    stale_jobs = (
        db.query(ScanJob)
        .filter(ScanJob.status == "running", ScanJob.started_at.is_not(None), ScanJob.started_at < cutoff)
        .all()
    )
    now = datetime.now(timezone.utc)
    for job in stale_jobs:
        job.status = "failed"
        job.completed_at = now
        job.error_message = f"Recovered stale running job after exceeding {age} minute threshold."
        if job.repository_id:
            repo = db.get(Repository, job.repository_id)
            if repo and repo.last_scan_status == "running":
                repo.last_scan_status = "failed"
        if job.website_id:
            site = db.get(Website, job.website_id)
            if site and site.last_scan_status == "running":
                site.last_scan_status = "failed"
    if stale_jobs:
        db.commit()
    return len(stale_jobs)


def _finalize_post_scan(db: Session, organization_id: int | None = None) -> None:
    """After a scan adds findings, run same-app org-scoped correlation and vectorized ML triage safely."""
    try:
        run_correlation(db, same_app_only=True, organization_id=organization_id)
    except Exception:
        db.rollback()
        logger.exception("Post-scan correlation failed")
    try:
        q = db.query(Finding).filter(Finding.ml_prediction.is_(None))
        if organization_id is not None:
            q = q.filter(Finding.organization_id == organization_id)
        unscored = q.all()
        if unscored:
            score_findings_batch(unscored)
            db.commit()
    except Exception:
        db.rollback()
        logger.exception("Post-scan ML scoring failed")


def execute_sast_job(
    db: Session,
    scan_job_id: int,
    expected_repository_id: int | None = None,
) -> ScanJob:
    job = db.get(ScanJob, scan_job_id)
    if not job or not job.repository_id:
        raise ValueError("Invalid SAST scan job.")
    if expected_repository_id is not None and int(job.repository_id) != int(expected_repository_id):
        raise PermissionError("Scan job repository does not match expected repository ID.")
    if job.cancel_requested:
        job.status = "cancelled"
        job.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(job)
        return job

    repo = db.get(Repository, job.repository_id)
    if not repo:
        raise ValueError("Repository not found.")

    org_id = job.organization_id or repo.organization_id
    if not repo.is_active:
        raise PermissionError("Repository is inactive and cannot be scanned.")
    if not repo.is_authorized:
        raise PermissionError("Repository is not marked as authorized for scanning.")
    if repo.organization_id != org_id:
        raise PermissionError("Repository does not belong to the scan job organization.")

    start_time = datetime.now(timezone.utc)
    job.status = "running"
    job.started_at = start_time
    repo.last_scan_status = "running"
    db.commit()

    temp_clone_dir = None
    try:
        scan_path = repo.local_path
        if not scan_path:
            if get_settings().GIT_AUTO_CLONE_ENABLED:
                temp_clone_dir = clone_repo_temporarily(
                    repo.github_url,
                    branch=job.branch or repo.default_branch,
                    commit_sha=job.commit_sha,
                    organization_id=org_id,
                )
                scan_path = str(temp_clone_dir)
            else:
                raise RuntimeError(
                    "Repository has no local_path configured. Clone the authorized repo inside "
                    "SEMGREP_ALLOWED_BASE_DIR/org_<id> and set local_path (or enable GIT_AUTO_CLONE_ENABLED=true)."
                )
        normalized = run_semgrep_scan(
            scan_path,
            repository_id=repo.id,
            scan_job_id=job.id,
            organization_id=org_id,
        )
        db.refresh(job)
        if job.cancel_requested:
            job.status = "cancelled"
            repo.last_scan_status = "cancelled"
            db.commit()
            return job
        for item in normalized:
            item["organization_id"] = org_id
            if job.commit_sha:
                item["commit_sha"] = job.commit_sha
            upsert_finding(db, item)
        job.findings_count = len(normalized)
        job.status = "completed"
        repo.last_scan_status = "completed"
        db.commit()
        _finalize_post_scan(db, organization_id=org_id)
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
        if temp_clone_dir is not None:
            shutil.rmtree(temp_clone_dir, ignore_errors=True)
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
    if job.cancel_requested:
        job.status = "cancelled"
        job.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(job)
        return job

    site = db.get(Website, job.website_id)
    if not site:
        raise ValueError("Website not found.")

    org_id = job.organization_id or site.organization_id
    if not site.is_active:
        raise PermissionError("Website is inactive and cannot be scanned.")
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
        db.refresh(job)
        if job.cancel_requested:
            job.status = "cancelled"
            site.last_scan_status = "cancelled"
            db.commit()
            return job
        for item in normalized:
            item["organization_id"] = org_id
            upsert_finding(db, item)
        job.findings_count = len(normalized)
        job.status = "completed"
        site.last_scan_status = "completed"
        db.commit()
        _finalize_post_scan(db, organization_id=org_id)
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
    branch: str | None = None,
    commit_sha: str | None = None,
    github_event_id: int | None = None,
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

    settings = get_settings()
    active_count = (
        db.query(ScanJob)
        .filter(ScanJob.repository_id == repo.id, ScanJob.status.in_(["queued", "running"]))
        .count()
    )
    if active_count >= settings.MAX_CONCURRENT_SCANS_PER_TARGET:
        raise RuntimeError(
            f"Concurrency limit reached ({settings.MAX_CONCURRENT_SCANS_PER_TARGET}) for repository '{repo.name}'."
        )

    job = ScanJob(
        organization_id=repo.organization_id,
        scan_type="sast",
        status="queued",
        trigger_source=trigger_source,
        dedup_key=dedup_key,
        repository_id=repo.id,
        target_name=repo.name,
        branch=branch or repo.default_branch,
        commit_sha=commit_sha,
        github_event_id=github_event_id,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    if settings.USE_CELERY_WORKERS:
        from app.core.request_context import get_request_id
        from app.services.celery_app import run_sast_job_task
        task = run_sast_job_task.delay(job.id, repo.organization_id, get_request_id(), repo.id)
        job.celery_task_id = task.id
        db.commit()
        db.refresh(job)
        return job

    return execute_sast_job(db, job.id, expected_repository_id=repo.id)


def dispatch_dast_job(
    db: Session,
    site: Website,
    mode: str = "passive",
    trigger_source: str = "manual",
) -> ScanJob:
    settings = get_settings()
    active_count = (
        db.query(ScanJob)
        .filter(ScanJob.website_id == site.id, ScanJob.status.in_(["queued", "running"]))
        .count()
    )
    if active_count >= settings.MAX_CONCURRENT_SCANS_PER_TARGET:
        raise RuntimeError(
            f"Concurrency limit reached ({settings.MAX_CONCURRENT_SCANS_PER_TARGET}) for website '{site.name}'."
        )

    job = ScanJob(
        organization_id=site.organization_id,
        scan_type=f"dast_{mode}",
        status="queued",
        trigger_source=trigger_source,
        website_id=site.id,
        target_name=site.name,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    if settings.USE_CELERY_WORKERS:
        from app.core.request_context import get_request_id
        from app.services.celery_app import run_dast_job_task
        task = run_dast_job_task.delay(job.id, mode, site.organization_id, get_request_id())
        job.celery_task_id = task.id
        db.commit()
        db.refresh(job)
        return job

    return execute_dast_job(db, job.id, mode=mode)
