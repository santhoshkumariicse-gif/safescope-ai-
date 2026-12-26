import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import update
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.core.rate_limit import enforce_rate_limit
from app.models.models import AuditLog, User, Website, WebsiteVerificationChallenge
from app.schemas.schemas import (
    ChallengeProvisionOut,
    ChallengeStatusOut,
    ChallengeVerifyRequest,
    WebsiteCreate,
    WebsiteOut,
    WebsiteUpdate,
    WebsiteVerifyRequest,
)
from app.services.ownership_verifier import (
    DNS_TXT_PREFIX,
    WELL_KNOWN_PATH,
    normalize_and_validate_origin,
    verify_dns_txt_challenge,
    verify_http_well_known_challenge,
)
from app.utils.url_validator import validate_target_url

router = APIRouter(prefix="/websites", tags=["Websites"])
_MAX_CHALLENGE_ATTEMPTS = 10


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _serialize_website(site: Website, current_user: User) -> WebsiteOut:
    settings = get_settings()
    # Only expose legacy token for local_lab targets when lab mode is enabled
    show_token = (
        current_user.role in {"admin", "analyst"}
        and not site.ownership_verified
        and site.environment == "local_lab"
        and settings.ZAP_ALLOW_LOCAL_TESTING_TARGETS
    )
    return WebsiteOut(
        id=site.id,
        name=site.name,
        url=site.url,
        normalized_hostname=site.normalized_hostname,
        environment=site.environment,
        verification_token=site.verification_token if show_token else None,
        verification_method=site.verification_method,
        ownership_verified=site.ownership_verified,
        verified_at=site.verified_at,
        is_active=site.is_active,
        active_scan_approved=site.active_scan_approved,
        last_scan_status=site.last_scan_status,
        created_at=site.created_at,
    )


def _compute_normalized_hostname(url: str, environment: str) -> str:
    if environment == "local_lab":
        parsed = urlparse(url.strip())
        return (parsed.hostname or "").strip().rstrip(".").lower()
    _, ascii_host, _ = normalize_and_validate_origin(url)
    return ascii_host


def _revoke_pending_challenges(db: Session, org_id: int, website_id: int) -> None:
    db.execute(
        update(WebsiteVerificationChallenge)
        .where(
            WebsiteVerificationChallenge.organization_id == org_id,
            WebsiteVerificationChallenge.website_id == website_id,
            WebsiteVerificationChallenge.status == "pending",
        )
        .values(status="revoked", consumed_at=_utcnow())
    )


def _create_challenge(
    site: Website,
    method: str,
    request: Request,
    db: Session,
    current_user: User,
) -> ChallengeProvisionOut:
    settings = get_settings()
    if not site.is_active:
        raise HTTPException(status_code=400, detail="Cannot create verification challenge for an inactive website.")
    if site.environment == "local_lab":
        raise HTTPException(
            status_code=400,
            detail="External DNS/HTTP challenges are for staging and production websites, not local_lab targets.",
        )
    try:
        scheme, hostname, _ = normalize_and_validate_origin(site.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"URL rejected for ownership challenge: {exc}")

    enforce_rate_limit(
        request,
        "ownership_challenge_create",
        settings.OWNERSHIP_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
        account_identifier=f"{current_user.id}:{hostname}",
    )

    _revoke_pending_challenges(db, current_user.organization_id, site.id)

    raw_token = f"ssv_{secrets.token_urlsafe(32)}"
    token_hash = _hash_token(raw_token)
    expires_at = _utcnow() + timedelta(minutes=max(5, settings.OWNERSHIP_CHALLENGE_TTL_MINUTES))
    record_name = f"{DNS_TXT_PREFIX}.{hostname}" if method == "dns_txt" else None
    challenge_url = f"{scheme}://{hostname}{WELL_KNOWN_PATH}" if method == "http_well_known" else None

    challenge = WebsiteVerificationChallenge(
        organization_id=current_user.organization_id,
        website_id=site.id,
        hostname=hostname,
        method=method,
        token_hash=token_hash,
        record_name=record_name,
        challenge_url=challenge_url,
        status="pending",
        attempts=0,
        expires_at=expires_at,
        created_by_id=current_user.id,
    )
    db.add(challenge)
    db.flush()
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action=f"challenge_created_{method}",
            resource=f"website:{site.id}",
            details=f"challenge_id={challenge.id}, host={hostname}",
        )
    )
    db.commit()
    db.refresh(challenge)
    return ChallengeProvisionOut(
        id=challenge.id,
        website_id=challenge.website_id,
        hostname=challenge.hostname,
        method=challenge.method,
        record_name=challenge.record_name,
        challenge_url=challenge.challenge_url,
        status=challenge.status,
        last_error=challenge.last_error,
        attempts=challenge.attempts,
        expires_at=challenge.expires_at,
        consumed_at=challenge.consumed_at,
        created_at=challenge.created_at,
        expected_value=raw_token,
    )


@router.get("", response_model=list[WebsiteOut])
def list_websites(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    sites = (
        db.query(Website)
        .filter(Website.organization_id == current_user.organization_id)
        .order_by(Website.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [_serialize_website(s, current_user) for s in sites]


@router.post("", response_model=WebsiteOut, status_code=status.HTTP_201_CREATED)
def create_website(
    payload: WebsiteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    settings = get_settings()
    ok, reason = validate_target_url(
        payload.url,
        allow_local_testing_targets=settings.ZAP_ALLOW_LOCAL_TESTING_TARGETS,
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"URL rejected: {reason}")

    if payload.environment == "production" and payload.active_scan_approved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Active scanning cannot be enabled for production websites.",
        )

    try:
        norm_host = _compute_normalized_hostname(payload.url, payload.environment)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"URL rejected: {exc}")

    site = Website(
        organization_id=current_user.organization_id,
        name=payload.name.strip(),
        url=payload.url.strip(),
        normalized_hostname=norm_host,
        environment=payload.environment,
        verification_token=f"safescope-verify-{secrets.token_hex(12)}",
        ownership_verified=False,
        is_active=True,
        active_scan_approved=payload.active_scan_approved,
        owner_id=current_user.id,
    )
    db.add(site)
    db.flush()
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="create",
            resource=f"website:{site.id}",
            details=site.url,
        )
    )
    db.commit()
    db.refresh(site)
    return _serialize_website(site, current_user)


@router.patch("/{website_id}", response_model=WebsiteOut)
def update_website(
    website_id: int,
    payload: WebsiteUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    settings = get_settings()
    site = (
        db.query(Website)
        .filter(Website.id == website_id, Website.organization_id == current_user.organization_id)
        .first()
    )
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")

    new_env = payload.environment if payload.environment is not None else site.environment
    new_active_scan = (
        payload.active_scan_approved if payload.active_scan_approved is not None else site.active_scan_approved
    )
    if new_env == "production" and new_active_scan:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Active scanning cannot be enabled for production websites.",
        )

    if payload.url is not None or payload.environment is not None:
        new_url = (payload.url if payload.url is not None else site.url).strip()
        ok, reason = validate_target_url(
            new_url,
            allow_local_testing_targets=settings.ZAP_ALLOW_LOCAL_TESTING_TARGETS,
        )
        if not ok:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"URL rejected: {reason}")
        try:
            new_host = _compute_normalized_hostname(new_url, new_env)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"URL rejected: {exc}")

        if new_host != site.normalized_hostname or new_env != site.environment:
            site.ownership_verified = False
            site.verification_method = None
            site.verified_at = None
            site.verification_token = f"safescope-verify-{secrets.token_hex(12)}"
            _revoke_pending_challenges(db, current_user.organization_id, site.id)
        site.url = new_url
        site.normalized_hostname = new_host
        site.environment = new_env

    if payload.name is not None:
        site.name = payload.name.strip()
    if payload.active_scan_approved is not None:
        site.active_scan_approved = payload.active_scan_approved
    if payload.is_active is not None:
        site.is_active = payload.is_active
        if not payload.is_active:
            _revoke_pending_challenges(db, current_user.organization_id, site.id)

    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="update",
            resource=f"website:{site.id}",
            details=f"host={site.normalized_hostname}, verified={site.ownership_verified}",
        )
    )
    db.commit()
    db.refresh(site)
    return _serialize_website(site, current_user)


@router.post("/{website_id}/verify", response_model=WebsiteOut)
def verify_website(
    website_id: int,
    payload: WebsiteVerifyRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    """Legacy token-echo verification — STRICTLY restricted to local_lab targets."""
    settings = get_settings()
    site = (
        db.query(Website)
        .filter(Website.id == website_id, Website.organization_id == current_user.organization_id)
        .first()
    )
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    if site.environment != "local_lab" or not settings.ZAP_ALLOW_LOCAL_TESTING_TARGETS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Self-echo verification is disabled for non-lab websites. Use DNS TXT or HTTP .well-known challenges.",
        )
    if not secrets.compare_digest(site.verification_token, payload.verification_token.strip()):
        raise HTTPException(status_code=400, detail="Verification token does not match.")
    site.ownership_verified = True
    site.verification_method = "local_lab_token"
    site.verified_at = _utcnow()
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="verify",
            resource=f"website:{site.id}",
            details="Local lab token verified",
        )
    )
    db.commit()
    db.refresh(site)
    return _serialize_website(site, current_user)


@router.post("/{website_id}/challenges/dns-txt", response_model=ChallengeProvisionOut, status_code=status.HTTP_201_CREATED)
def create_dns_txt_challenge(
    website_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    site = (
        db.query(Website)
        .filter(Website.id == website_id, Website.organization_id == current_user.organization_id)
        .first()
    )
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    return _create_challenge(site, "dns_txt", request, db, current_user)


@router.post("/{website_id}/challenges/well-known", response_model=ChallengeProvisionOut, status_code=status.HTTP_201_CREATED)
def create_well_known_challenge(
    website_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    site = (
        db.query(Website)
        .filter(Website.id == website_id, Website.organization_id == current_user.organization_id)
        .first()
    )
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    return _create_challenge(site, "http_well_known", request, db, current_user)


@router.get("/{website_id}/challenges", response_model=list[ChallengeStatusOut])
def list_website_challenges(
    website_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    site = (
        db.query(Website)
        .filter(Website.id == website_id, Website.organization_id == current_user.organization_id)
        .first()
    )
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    return (
        db.query(WebsiteVerificationChallenge)
        .filter(
            WebsiteVerificationChallenge.website_id == site.id,
            WebsiteVerificationChallenge.organization_id == current_user.organization_id,
        )
        .order_by(WebsiteVerificationChallenge.created_at.desc())
        .limit(20)
        .all()
    )


@router.post("/{website_id}/challenges/{challenge_id}/verify", response_model=ChallengeStatusOut)
def verify_website_challenge(
    website_id: int,
    challenge_id: int,
    payload: ChallengeVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    settings = get_settings()
    site = (
        db.query(Website)
        .filter(Website.id == website_id, Website.organization_id == current_user.organization_id)
        .first()
    )
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    if not site.is_active:
        raise HTTPException(status_code=400, detail="Website is inactive.")

    challenge = (
        db.query(WebsiteVerificationChallenge)
        .filter(
            WebsiteVerificationChallenge.id == challenge_id,
            WebsiteVerificationChallenge.website_id == site.id,
            WebsiteVerificationChallenge.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not challenge:
        raise HTTPException(status_code=404, detail="Verification challenge not found.")

    enforce_rate_limit(
        request,
        "ownership_challenge_verify",
        settings.OWNERSHIP_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
        account_identifier=f"{current_user.id}:{challenge.hostname}",
    )

    if challenge.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Challenge cannot be verified because its status is '{challenge.status}'.",
        )

    now = _utcnow()
    if _as_utc(challenge.expires_at) <= now:
        db.execute(
            update(WebsiteVerificationChallenge)
            .where(
                WebsiteVerificationChallenge.id == challenge.id,
                WebsiteVerificationChallenge.organization_id == current_user.organization_id,
                WebsiteVerificationChallenge.status == "pending",
            )
            .values(status="expired", last_error="Challenge expired before verification completed.")
        )
        db.commit()
        raise HTTPException(status_code=400, detail="Verification challenge has expired.")

    try:
        _, current_host, _ = normalize_and_validate_origin(site.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Website URL rejected: {exc}")

    if current_host != challenge.hostname:
        db.execute(
            update(WebsiteVerificationChallenge)
            .where(
                WebsiteVerificationChallenge.id == challenge.id,
                WebsiteVerificationChallenge.organization_id == current_user.organization_id,
                WebsiteVerificationChallenge.status == "pending",
            )
            .values(status="revoked", last_error="Website hostname changed after challenge creation.")
        )
        site.ownership_verified = False
        site.verification_method = None
        site.verified_at = None
        db.commit()
        raise HTTPException(
            status_code=400,
            detail="Website hostname changed after challenge creation; generate a new challenge.",
        )

    supplied_token = payload.verification_token.strip()
    if not hmac.compare_digest(_hash_token(supplied_token), challenge.token_hash):
        new_attempts = challenge.attempts + 1
        new_status = "failed" if new_attempts >= _MAX_CHALLENGE_ATTEMPTS else "pending"
        db.execute(
            update(WebsiteVerificationChallenge)
            .where(
                WebsiteVerificationChallenge.id == challenge.id,
                WebsiteVerificationChallenge.organization_id == current_user.organization_id,
                WebsiteVerificationChallenge.status == "pending",
            )
            .values(
                attempts=new_attempts,
                status=new_status,
                last_error="Supplied verification token does not match challenge.",
            )
        )
        db.commit()
        raise HTTPException(status_code=400, detail="Verification token does not match challenge.")

    timeout = float(settings.OWNERSHIP_VERIFY_TIMEOUT_SECONDS)
    if challenge.method == "dns_txt":
        ok, message = verify_dns_txt_challenge(
            challenge.hostname,
            supplied_token,
            timeout=min(timeout, 3.0),
            lifetime=timeout,
        )
    elif challenge.method == "http_well_known":
        ok, message = verify_http_well_known_challenge(
            site.url,
            supplied_token,
            timeout=timeout,
            max_bytes=int(settings.OWNERSHIP_VERIFY_MAX_BYTES),
            allow_redirects=False,
            max_redirects=int(settings.OWNERSHIP_VERIFY_MAX_REDIRECTS),
        )
    else:
        raise HTTPException(status_code=400, detail="Unsupported verification method.")

    if not ok:
        new_attempts = challenge.attempts + 1
        new_status = "failed" if new_attempts >= _MAX_CHALLENGE_ATTEMPTS else "pending"
        res = db.execute(
            update(WebsiteVerificationChallenge)
            .where(
                WebsiteVerificationChallenge.id == challenge.id,
                WebsiteVerificationChallenge.organization_id == current_user.organization_id,
                WebsiteVerificationChallenge.status == "pending",
            )
            .values(
                attempts=new_attempts,
                status=new_status,
                last_error=message[:300],
            )
        )
        db.add(
            AuditLog(
                organization_id=current_user.organization_id,
                user_id=current_user.id,
                action="ownership_verify_failed",
                resource=f"website:{site.id}",
                details=f"challenge_id={challenge.id}, method={challenge.method}, reason={message[:150]}",
            )
        )
        db.commit()
        if res.rowcount != 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Challenge was already consumed or updated by another request.",
            )
        raise HTTPException(status_code=400, detail=message)

    # Atomic single-use consumption on success
    res = db.execute(
        update(WebsiteVerificationChallenge)
        .where(
            WebsiteVerificationChallenge.id == challenge.id,
            WebsiteVerificationChallenge.organization_id == current_user.organization_id,
            WebsiteVerificationChallenge.status == "pending",
        )
        .values(
            status="verified",
            consumed_at=now,
            attempts=WebsiteVerificationChallenge.attempts + 1,
            last_error=None,
        )
    )
    if res.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge was already consumed by a concurrent request.",
        )

    site.ownership_verified = True
    site.verification_method = challenge.method
    site.verified_at = now
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="website_ownership_verified",
            resource=f"website:{site.id}",
            details=f"challenge_id={challenge.id}, method={challenge.method}, host={challenge.hostname}",
        )
    )
    db.commit()
    db.refresh(challenge)
    return challenge


@router.post("/{website_id}/challenges/{challenge_id}/revoke", response_model=ChallengeStatusOut)
def revoke_website_challenge(
    website_id: int,
    challenge_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    challenge = (
        db.query(WebsiteVerificationChallenge)
        .filter(
            WebsiteVerificationChallenge.id == challenge_id,
            WebsiteVerificationChallenge.website_id == website_id,
            WebsiteVerificationChallenge.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not challenge:
        raise HTTPException(status_code=404, detail="Verification challenge not found.")
    if challenge.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Only pending challenges can be revoked (current status: '{challenge.status}').",
        )
    res = db.execute(
        update(WebsiteVerificationChallenge)
        .where(
            WebsiteVerificationChallenge.id == challenge.id,
            WebsiteVerificationChallenge.organization_id == current_user.organization_id,
            WebsiteVerificationChallenge.status == "pending",
        )
        .values(status="revoked", consumed_at=_utcnow(), last_error="Revoked by user.")
    )
    if res.rowcount != 1:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Challenge state changed concurrently.")
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="challenge_revoked",
            resource=f"website:{website_id}",
            details=f"challenge_id={challenge_id}",
        )
    )
    db.commit()
    db.refresh(challenge)
    return challenge


@router.delete("/{website_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_website(
    website_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    site = (
        db.query(Website)
        .filter(Website.id == website_id, Website.organization_id == current_user.organization_id)
        .first()
    )
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    db.delete(site)
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="delete",
            resource=f"website:{website_id}",
            details=site.url,
        )
    )
    db.commit()
