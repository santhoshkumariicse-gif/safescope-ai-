import logging
from celery import Celery
from celery.signals import task_failure
from app.core.config import get_settings
from app.core.logging_config import setup_logging

settings = get_settings()
setup_logging(settings.LOG_LEVEL, settings.LOG_FORMAT)
logger = logging.getLogger(__name__)

celery_app = Celery(
    "safescope_workers",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_track_started=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_soft_time_limit=300,
    task_time_limit=360,
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=50,
    task_default_retry_delay=10,
    broker_connection_retry_on_startup=True,
)


@task_failure.connect
def _record_task_failure(sender=None, task_id=None, exception=None, args=None, kwargs=None, **_extra) -> None:
    """Log dead-letter/exhausted Celery task failures without leaking secrets or payloads."""
    logger.error(
        "Celery task permanently failed: task=%s task_id=%s error_type=%s",
        getattr(sender, "name", "unknown"),
        task_id,
        type(exception).__name__ if exception else "unknown",
    )


def _validate_org_id(organization_id: int | None) -> int:
    if organization_id is None or isinstance(organization_id, bool) or int(organization_id) <= 0:
        raise ValueError("Explicit positive organization_id is required for tenant-scoped Celery tasks.")
    return int(organization_id)


@celery_app.task(
    bind=True,
    max_retries=3,
    retry_backoff=True,
    retry_backoff_max=120,
    retry_jitter=True,
    name="safescope.run_sast_job",
)
def run_sast_job_task(
    self,
    scan_job_id: int,
    organization_id: int,
    request_id: str | None = None,
    expected_repository_id: int | None = None,
) -> dict:
    from app.core.request_context import set_request_id
    from app.core.rls import tenant_session
    from app.services.event_manager import execute_sast_job

    set_request_id(request_id)
    org_id = _validate_org_id(organization_id)
    try:
        with tenant_session(org_id) as db:
            job = execute_sast_job(
                db,
                scan_job_id,
                expected_repository_id=expected_repository_id,
            )
            return {
                "scan_job_id": job.id,
                "organization_id": org_id,
                "repository_id": job.repository_id,
                "status": job.status,
                "findings": job.findings_count,
            }
    except PermissionError:
        logger.warning(
            "Celery SAST job %s rejected due to authorization/tenant mismatch (org=%s, expected_repo=%s)",
            scan_job_id,
            org_id,
            expected_repository_id,
        )
        raise
    except Exception as exc:
        logger.exception("Celery SAST job %s (org=%s) failed", scan_job_id, org_id)
        raise self.retry(exc=exc)


@celery_app.task(
    bind=True,
    max_retries=3,
    retry_backoff=True,
    retry_backoff_max=120,
    retry_jitter=True,
    name="safescope.run_dast_job",
)
def run_dast_job_task(
    self,
    scan_job_id: int,
    mode: str = "passive",
    organization_id: int | None = None,
    request_id: str | None = None,
) -> dict:
    from app.core.request_context import set_request_id
    from app.core.rls import tenant_session
    from app.services.event_manager import execute_dast_job

    set_request_id(request_id)
    org_id = _validate_org_id(organization_id)
    try:
        with tenant_session(org_id) as db:
            job = execute_dast_job(db, scan_job_id, mode=mode)
            return {
                "scan_job_id": job.id,
                "organization_id": org_id,
                "status": job.status,
                "findings": job.findings_count,
            }
    except PermissionError:
        logger.warning("Celery DAST job %s rejected due to authorization/tenant mismatch (org=%s)", scan_job_id, org_id)
        raise
    except Exception as exc:
        logger.exception("Celery DAST job %s (org=%s) failed", scan_job_id, org_id)
        raise self.retry(exc=exc)
