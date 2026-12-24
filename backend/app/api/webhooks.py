import json
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import GitHubEvent, Repository, User
from app.schemas.schemas import GitHubEventOut
from app.services.event_manager import dispatch_sast_job
from app.services.github_service import extract_github_event_details, verify_github_signature

router = APIRouter(prefix="/webhooks", tags=["GitHub Webhooks"])


def _extract_repo_slug(url: str) -> str:
    """Return normalized 'owner/repo' slug from a GitHub URL for exact matching."""
    path = urlparse(url.strip()).path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return path.lower()


@router.get("/events", response_model=list[GitHubEventOut])
def list_events(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.query(GitHubEvent).order_by(GitHubEvent.created_at.desc()).limit(50).all()


@router.post("/github")
async def receive_github_webhook(
    request: Request,
    db: Session = Depends(get_db),
    x_github_event: str = Header(default="ping"),
    x_github_delivery: str = Header(default=""),
    x_hub_signature_256: str | None = Header(default=None),
):
    settings = get_settings()
    raw_body = await request.body()

    if not verify_github_signature(raw_body, x_hub_signature_256, settings.GITHUB_WEBHOOK_SECRET):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitHub webhook HMAC-SHA256 signature.",
        )

    if not x_github_delivery:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing X-GitHub-Delivery header.",
        )

    # Deduplicate webhook delivery IDs
    duplicate = db.query(GitHubEvent).filter(GitHubEvent.delivery_id == x_github_delivery).first()
    if duplicate:
        return {"status": "duplicate_ignored", "delivery_id": x_github_delivery}

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload.",
        )
    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object.",
        )

    details = extract_github_event_details(x_github_event, payload)
    repo_full_name = details["repository_full_name"]
    target_slug = repo_full_name.strip("/").lower()

    # Exact owner/repo match avoids substring spoofing (e.g. 'org/app' matching 'evil-org/app-fork')
    matched_repo = next(
        (r for r in db.query(Repository).all() if _extract_repo_slug(r.github_url) == target_slug),
        None,
    )

    event = GitHubEvent(
        delivery_id=x_github_delivery,
        event_type=x_github_event,
        repository_full_name=repo_full_name,
        branch=details["branch"],
        commit_sha=details["commit_sha"],
        changed_files=details["changed_files"],
        signature_valid=True,
        processing_status="received",
        repository_id=matched_repo.id if matched_repo else None,
        payload_summary={"action": payload.get("action"), "ref": payload.get("ref")},
    )
    db.add(event)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return {"status": "duplicate_ignored", "delivery_id": x_github_delivery}
    db.refresh(event)

    triggered_job_id = None
    if matched_repo and matched_repo.is_authorized and x_github_event in {"push", "pull_request"}:
        dedup_key = f"gh:{matched_repo.id}:{details['commit_sha'] or x_github_delivery}"
        job = dispatch_sast_job(db, matched_repo, trigger_source=f"github_{x_github_event}", dedup_key=dedup_key)
        event.processing_status = "scan_triggered"
        triggered_job_id = job.id
        db.commit()
    elif x_github_event == "ping":
        event.processing_status = "ping_ok"
        db.commit()
    else:
        event.processing_status = "recorded_no_linked_repo"
        db.commit()

    return {
        "status": event.processing_status,
        "delivery_id": x_github_delivery,
        "scan_job_id": triggered_job_id,
    }
