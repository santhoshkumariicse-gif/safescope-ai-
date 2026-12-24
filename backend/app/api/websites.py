import secrets
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.models.models import AuditLog, User, Website
from app.schemas.schemas import WebsiteCreate, WebsiteOut, WebsiteVerifyRequest
from app.utils.url_validator import validate_target_url

router = APIRouter(prefix="/websites", tags=["Websites"])


def _serialize_website(site: Website, current_user: User) -> WebsiteOut:
    # Hide verification token from viewers and after verification completes
    show_token = current_user.role in {"admin", "analyst"} and not site.ownership_verified
    return WebsiteOut(
        id=site.id,
        name=site.name,
        url=site.url,
        environment=site.environment,
        verification_token=site.verification_token if show_token else None,
        ownership_verified=site.ownership_verified,
        active_scan_approved=site.active_scan_approved,
        last_scan_status=site.last_scan_status,
        created_at=site.created_at,
    )


@router.get("", response_model=list[WebsiteOut])
def list_websites(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    sites = (
        db.query(Website)
        .filter(Website.organization_id == current_user.organization_id)
        .order_by(Website.created_at.desc())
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

    site = Website(
        organization_id=current_user.organization_id,
        name=payload.name.strip(),
        url=payload.url.strip(),
        environment=payload.environment,
        verification_token=f"safescope-verify-{secrets.token_hex(12)}",
        ownership_verified=False,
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


@router.post("/{website_id}/verify", response_model=WebsiteOut)
def verify_website(
    website_id: int,
    payload: WebsiteVerifyRequest,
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
    if not secrets.compare_digest(site.verification_token, payload.verification_token.strip()):
        raise HTTPException(status_code=400, detail="Verification token does not match.")
    site.ownership_verified = True
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="verify",
            resource=f"website:{site.id}",
            details="Token verified",
        )
    )
    db.commit()
    db.refresh(site)
    return _serialize_website(site, current_user)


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
