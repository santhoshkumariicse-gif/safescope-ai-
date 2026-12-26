import json
import logging
import re
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.core.rate_limit import enforce_rate_limit
from app.core.rls import set_rls_bypass, set_tenant_context
from app.models.models import AuditLog, GitHubEvent, Repository, User
from app.schemas.schemas import GitHubEventOut
from app.services.event_manager import dispatch_sast_job
from app.services.github_service import extract_github_event_details, verify_github_signature
from app.services.webhook_crypto import decrypt_webhook_secret

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/webhooks", tags=["GitHub Webhooks"])

ALLOWED_GITHUB_EVENTS = frozenset({"ping", "push", "pull_request"})
_DELIVERY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,120}$")
_ROUTE_ID_RE = re.compile(r"^[a-f0-9]{32,64}$")


def _extract_repo_slug(url: str) -> str:
    """Return normalized 'owner/repo' slug from a GitHub URL for exact matching."""
    path = urlparse(url.strip()).path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return path.lower()


def _webhook_aad(org_id: int, repo_id: int) -> str:
    return f"org:{int(org_id)}:repo:{int(repo_id)}"


def _verify_repo_secret(raw_body: bytes, signature: str | None, repo: Repository) -> bool:
    """Verify HMAC-SHA256 against the repo's encrypted current (or previous rotated) secret."""
    if not repo.webhook_secret_encrypted:
        return False
    aad = _webhook_aad(repo.organization_id, repo.id)
    try:
        current_secret = decrypt_webhook_secret(repo.webhook_secret_encrypted, associated_data=aad)
        if verify_github_signature(raw_body, signature, current_secret):
            return True
    except ValueError:
        logger.warning("Failed to decrypt primary webhook secret for repo_id=%s", repo.id)
    if repo.webhook_previous_secret_encrypted:
        try:
            prev_secret = decrypt_webhook_secret(repo.webhook_previous_secret_encrypted, associated_data=aad)
            if verify_github_signature(raw_body, signature, prev_secret):
                return True
        except ValueError:
            logger.warning("Failed to decrypt previous webhook secret for repo_id=%s", repo.id)
    return False


def _audit_webhook(
    db: Session,
    org_id: int | None,
    action: str,
    resource: str,
    details: str,
) -> None:
    if org_id is None:
        return
    try:
        db.add(
            AuditLog(
                organization_id=org_id,
                user_id=None,
                action=action,
                resource=resource[:120],
                details=details[:500],
            )
        )
        db.commit()
    except Exception:
        db.rollback()


def _extract_repo_identity(payload: dict) -> tuple[int | None, str | None]:
    repo_info = payload.get("repository") or {}
    raw_id = repo_info.get("id")
    repo_id = raw_id if isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id > 0 else None
    owner_info = repo_info.get("owner") or {}
    owner_login = None
    if isinstance(owner_info, dict) and isinstance(owner_info.get("login"), str):
        owner_login = owner_info["login"].strip().lower() or None
    elif isinstance(repo_info.get("full_name"), str) and "/" in repo_info["full_name"]:
        owner_login = repo_info["full_name"].split("/", 1)[0].strip().lower() or None
    return repo_id, owner_login


@router.get("/events", response_model=list[GitHubEventOut])
def list_events(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(GitHubEvent)
        .filter(GitHubEvent.organization_id == current_user.organization_id)
        .order_by(GitHubEvent.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.post("/events/{event_id}/retry")
def retry_webhook_event(
    event_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    event = (
        db.query(GitHubEvent)
        .filter(GitHubEvent.id == event_id, GitHubEvent.organization_id == current_user.organization_id)
        .first()
    )
    if not event:
        raise HTTPException(status_code=404, detail="Webhook event not found.")
    if not event.repository_id:
        raise HTTPException(status_code=400, detail="Webhook event is not linked to an authorized repository.")
    repo = (
        db.query(Repository)
        .filter(Repository.id == event.repository_id, Repository.organization_id == current_user.organization_id)
        .first()
    )
    if not repo or not repo.is_active or not repo.is_authorized:
        raise HTTPException(status_code=400, detail="Linked repository not found, inactive, or not authorized.")
    try:
        job = dispatch_sast_job(
            db,
            repo,
            trigger_source=f"retry_{event.event_type}",
            branch=event.branch,
            commit_sha=event.commit_sha,
            github_event_id=event.id,
        )
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Failed to enqueue retry scan job.",
        )
    event.processing_status = "scan_triggered"
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="webhook_retry",
            resource=f"github_event:{event.id}",
            details=f"Triggered scan job #{job.id}",
        )
    )
    db.commit()
    return {"status": "scan_triggered", "event_id": event.id, "scan_job_id": job.id}


@router.post("/github/{webhook_route_id}")
async def receive_repository_github_webhook(
    webhook_route_id: str,
    request: Request,
    db: Session = Depends(get_db),
    x_github_event: str = Header(default=""),
    x_github_delivery: str = Header(default=""),
    x_hub_signature_256: str | None = Header(default=None),
):
    """Per-repository tenant-isolated GitHub webhook route (Phase 6A)."""
    settings = get_settings()
    enforce_rate_limit(
        request,
        "webhook_github_repo",
        settings.WEBHOOK_RATE_LIMIT_PER_MINUTE,
        60,
        account_identifier=webhook_route_id,
    )
    if not _ROUTE_ID_RE.fullmatch(webhook_route_id):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook credentials or route.",
        )

    raw_body = await request.body()

    # Narrowly scoped lookup strictly by opaque route ID (never Repository.all())
    set_rls_bypass(db, reason="github_webhook_route_lookup")
    repo = (
        db.query(Repository)
        .filter(Repository.webhook_route_id == webhook_route_id)
        .first()
    )
    if (
        not repo
        or not repo.organization_id
        or not repo.is_active
        or not repo.webhook_active
        or not repo.webhook_secret_encrypted
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook credentials or route.",
        )

    # Verify HMAC-SHA256 strictly against this repository's encrypted secret(s)
    if not _verify_repo_secret(raw_body, x_hub_signature_256, repo):
        set_tenant_context(db, repo.organization_id)
        _audit_webhook(
            db,
            repo.organization_id,
            "webhook_rejected_signature",
            f"repo:{repo.id}",
            f"delivery={x_github_delivery[:40] if x_github_delivery else 'missing'}",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitHub webhook HMAC-SHA256 signature.",
        )

    # Immediately pin DB session to the owning organization (fail-closed RLS)
    set_tenant_context(db, repo.organization_id)

    event_type = (x_github_event or "").strip().lower()
    if event_type not in ALLOWED_GITHUB_EVENTS:
        _audit_webhook(db, repo.organization_id, "webhook_rejected_event", f"repo:{repo.id}", f"event={event_type[:40]}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported GitHub webhook event type.",
        )

    delivery_id = (x_github_delivery or "").strip()
    if not _DELIVERY_ID_RE.fullmatch(delivery_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing or invalid X-GitHub-Delivery header.",
        )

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

    # Never trust payload-supplied organization identifiers
    if "organization_id" in payload and payload["organization_id"] != repo.organization_id:
        _audit_webhook(db, repo.organization_id, "webhook_rejected_cross_org", f"repo:{repo.id}", "payload_org_mismatch")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Payload organization does not match registered repository.",
        )

    # Validate immutable GitHub repository identity
    details = extract_github_event_details(event_type, payload)
    payload_repo_id, payload_owner = _extract_repo_identity(payload)
    payload_slug = details["repository_full_name"].strip("/").lower()
    expected_slug = _extract_repo_slug(repo.github_url)

    if repo.github_repo_id is not None:
        if payload_repo_id != repo.github_repo_id:
            _audit_webhook(
                db,
                repo.organization_id,
                "webhook_rejected_repo_mismatch",
                f"repo:{repo.id}",
                f"expected_id={repo.github_repo_id}",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Webhook repository identity mismatch.",
            )
    if repo.github_owner_login:
        if not payload_owner or payload_owner != repo.github_owner_login.strip().lower():
            _audit_webhook(
                db,
                repo.organization_id,
                "webhook_rejected_owner_mismatch",
                f"repo:{repo.id}",
                "owner_mismatch",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Webhook repository owner mismatch.",
            )
    if event_type != "ping" and expected_slug and payload_slug != expected_slug:
        _audit_webhook(
            db,
            repo.organization_id,
            "webhook_rejected_slug_mismatch",
            f"repo:{repo.id}",
            "slug_mismatch",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Webhook repository name mismatch.",
        )

    # Atomic delivery deduplication
    duplicate = db.query(GitHubEvent).filter(GitHubEvent.delivery_id == delivery_id).first()
    if duplicate:
        _audit_webhook(db, repo.organization_id, "webhook_duplicate", f"repo:{repo.id}", f"delivery={delivery_id[:40]}")
        return {"status": "duplicate_ignored", "delivery_id": delivery_id}

    event = GitHubEvent(
        organization_id=repo.organization_id,
        delivery_id=delivery_id,
        event_type=event_type,
        repository_full_name=details["repository_full_name"],
        branch=details["branch"],
        commit_sha=details["commit_sha"],
        changed_files=details["changed_files"],
        signature_valid=True,
        processing_status="received",
        repository_id=repo.id,
        payload_summary={"action": payload.get("action"), "ref": payload.get("ref")},
    )
    db.add(event)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        _audit_webhook(db, repo.organization_id, "webhook_duplicate", f"repo:{repo.id}", f"delivery={delivery_id[:40]}")
        return {"status": "duplicate_ignored", "delivery_id": delivery_id}
    db.refresh(event)

    if event_type == "ping":
        event.processing_status = "ping_ok"
        db.add(
            AuditLog(
                organization_id=repo.organization_id,
                user_id=None,
                action="webhook_accepted_ping",
                resource=f"repo:{repo.id}",
                details=f"delivery={delivery_id[:40]}",
            )
        )
        db.commit()
        return {"status": "ping_ok", "delivery_id": delivery_id, "scan_job_id": None}

    if not repo.is_authorized:
        event.processing_status = "rejected_unauthorized"
        db.add(
            AuditLog(
                organization_id=repo.organization_id,
                user_id=None,
                action="webhook_rejected_unauthorized",
                resource=f"repo:{repo.id}",
                details=f"delivery={delivery_id[:40]}",
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Repository is not authorized for automated scanning.",
        )

    dedup_key = f"gh:{repo.organization_id}:{repo.id}:{details['commit_sha'] or delivery_id}"
    try:
        job = dispatch_sast_job(
            db,
            repo,
            trigger_source=f"github_{event_type}",
            dedup_key=dedup_key,
            branch=details["branch"],
            commit_sha=details["commit_sha"],
            github_event_id=event.id,
        )
    except Exception:
        db.rollback()
        failed_ev = db.get(GitHubEvent, event.id)
        if failed_ev:
            failed_ev.processing_status = "dispatch_failed"
            db.add(
                AuditLog(
                    organization_id=repo.organization_id,
                    user_id=None,
                    action="webhook_dispatch_failed",
                    resource=f"repo:{repo.id}",
                    details=f"delivery={delivery_id[:40]}",
                )
            )
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Failed to enqueue scan job for webhook event.",
        )

    event.processing_status = "scan_triggered"
    db.add(
        AuditLog(
            organization_id=repo.organization_id,
            user_id=None,
            action="webhook_accepted",
            resource=f"repo:{repo.id}",
            details=f"event={event_type}, delivery={delivery_id[:40]}, scan_job={job.id}",
        )
    )
    db.commit()
    return {
        "status": "scan_triggered",
        "delivery_id": delivery_id,
        "scan_job_id": job.id,
    }


@router.post("/github")
async def receive_github_webhook(
    request: Request,
    db: Session = Depends(get_db),
    x_github_event: str = Header(default="ping"),
    x_github_delivery: str = Header(default=""),
    x_hub_signature_256: str | None = Header(default=None),
):
    """
    Legacy global webhook endpoint (backward compatible for unlinked deliveries/tests).
    - NEVER calls Repository.all().
    - NEVER allows global secret to bypass a repository that has a per-repo secret configured.
    """
    settings = get_settings()
    enforce_rate_limit(request, "webhook_github", settings.WEBHOOK_RATE_LIMIT_PER_MINUTE, 60)
    raw_body = await request.body()

    event_type = (x_github_event or "ping").strip().lower()
    if event_type not in ALLOWED_GITHUB_EVENTS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported GitHub webhook event type.",
        )

    delivery_id = (x_github_delivery or "").strip()
    if not delivery_id or not _DELIVERY_ID_RE.fullmatch(delivery_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing or invalid X-GitHub-Delivery header.",
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        # Verify signature even on malformed JSON if possible so invalid sig still returns 401
        if not verify_github_signature(raw_body, x_hub_signature_256, settings.GITHUB_WEBHOOK_SECRET):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid GitHub webhook HMAC-SHA256 signature.",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload.",
        )
    if not isinstance(payload, dict):
        if not verify_github_signature(raw_body, x_hub_signature_256, settings.GITHUB_WEBHOOK_SECRET):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid GitHub webhook HMAC-SHA256 signature.",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object.",
        )

    details = extract_github_event_details(event_type, payload)
    repo_full_name = details["repository_full_name"]
    target_slug = repo_full_name.strip("/").lower()
    payload_repo_id, payload_owner = _extract_repo_identity(payload)

    # Narrowly scoped SQL lookup (NO Repository.all())
    set_rls_bypass(db, reason="github_webhook_dispatch")
    matched_repo: Repository | None = None
    if payload_repo_id is not None:
        matched_repo = (
            db.query(Repository)
            .filter(Repository.github_repo_id == payload_repo_id)
            .first()
        )
    if matched_repo is None and "/" in target_slug:
        repo_name_part = target_slug.split("/", 1)[1]
        candidates = (
            db.query(Repository)
            .filter(Repository.github_url.ilike(f"%{repo_name_part}%"))
            .limit(20)
            .all()
        )
        matched_repo = next(
            (r for r in candidates if _extract_repo_slug(r.github_url) == target_slug),
            None,
        )

    # If matched repo has a per-repo secret, NEVER fall back to global secret
    if matched_repo and matched_repo.webhook_secret_encrypted:
        sig_ok = _verify_repo_secret(raw_body, x_hub_signature_256, matched_repo)
    else:
        sig_ok = verify_github_signature(raw_body, x_hub_signature_256, settings.GITHUB_WEBHOOK_SECRET)

    if not sig_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitHub webhook HMAC-SHA256 signature.",
        )

    if matched_repo:
        if not matched_repo.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Repository is inactive.",
            )
        if "organization_id" in payload and payload["organization_id"] != matched_repo.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Payload organization does not match registered repository.",
            )
        if matched_repo.github_owner_login and payload_owner:
            if payload_owner != matched_repo.github_owner_login.strip().lower():
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Webhook repository owner mismatch.",
                )

    duplicate = db.query(GitHubEvent).filter(GitHubEvent.delivery_id == delivery_id).first()
    if duplicate:
        return {"status": "duplicate_ignored", "delivery_id": delivery_id}

    event = GitHubEvent(
        organization_id=matched_repo.organization_id if matched_repo else None,
        delivery_id=delivery_id,
        event_type=event_type,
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
        return {"status": "duplicate_ignored", "delivery_id": delivery_id}
    db.refresh(event)

    triggered_job_id = None
    if matched_repo and matched_repo.is_authorized and event_type in {"push", "pull_request"}:
        set_tenant_context(db, matched_repo.organization_id)
        dedup_key = f"gh:{matched_repo.organization_id}:{matched_repo.id}:{details['commit_sha'] or delivery_id}"
        try:
            job = dispatch_sast_job(
                db,
                matched_repo,
                trigger_source=f"github_{event_type}",
                dedup_key=dedup_key,
                branch=details["branch"],
                commit_sha=details["commit_sha"],
                github_event_id=event.id,
            )
        except Exception:
            db.rollback()
            failed_ev = db.get(GitHubEvent, event.id)
            if failed_ev:
                failed_ev.processing_status = "dispatch_failed"
                db.commit()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to enqueue scan job for webhook event.",
            )
        event.processing_status = "scan_triggered"
        triggered_job_id = job.id
        db.commit()
    elif event_type == "ping":
        event.processing_status = "ping_ok"
        db.commit()
    else:
        event.processing_status = "recorded_no_linked_repo"
        db.commit()

    return {
        "status": event.processing_status,
        "delivery_id": delivery_id,
        "scan_job_id": triggered_job_id,
    }
