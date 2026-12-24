import logging
from celery import Celery
from app.core.config import get_settings
from app.core.logging_config import setup_logging

settings = get_settings()
setup_logging(settings.LOG_LEVEL)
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
    task_default_retry_delay=10,
)


@celery_app.task(bind=True, max_retries=2, name="safescope.run_sast_job")
def run_sast_job_task(self, scan_job_id: int) -> dict:
    from app.core.database import SessionLocal
    from app.services.event_manager import execute_sast_job

    db = SessionLocal()
    try:
        job = execute_sast_job(db, scan_job_id)
        return {"scan_job_id": job.id, "status": job.status, "findings": job.findings_count}
    except Exception as exc:
        logger.exception("Celery SAST job %s failed", scan_job_id)
        raise self.retry(exc=exc)
    finally:
        db.close()


@celery_app.task(bind=True, max_retries=2, name="safescope.run_dast_job")
def run_dast_job_task(self, scan_job_id: int, mode: str = "passive") -> dict:
    from app.core.database import SessionLocal
    from app.services.event_manager import execute_dast_job

    db = SessionLocal()
    try:
        job = execute_dast_job(db, scan_job_id, mode=mode)
        return {"scan_job_id": job.id, "status": job.status, "findings": job.findings_count}
    except Exception as exc:
        logger.exception("Celery DAST job %s failed", scan_job_id)
        raise self.retry(exc=exc)
    finally:
        db.close()
