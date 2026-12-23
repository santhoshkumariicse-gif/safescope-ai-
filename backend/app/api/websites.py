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


@router.get("", response_model=list[WebsiteOut])
def list_websites(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.query(Website).order_by(Website.created_at.desc()).all()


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
    db.add(AuditLog(user_id=current_user.id, action="create", resource=f"website:{site.id}", details=site.url))
    db.commit()
    db.refresh(site)
    return site


@router.post("/{website_id}/verify", response_model=WebsiteOut)
def verify_website(
    website_id: int,
    payload: WebsiteVerifyRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    site = db.get(Website, website_id)
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    if not secrets.compare_digest(site.verification_token, payload.verification_token.strip()):
        raise HTTPException(status_code=400, detail="Verification token does not match.")
    site.ownership_verified = True
    db.add(AuditLog(user_id=current_user.id, action="verify", resource=f"website:{site.id}", details="Token verified"))
    db.commit()
    db.refresh(site)
    return site


@router.delete("/{website_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_website(
    website_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    site = db.get(Website, website_id)
    if not site:
        raise HTTPException(status_code=404, detail="Website not found.")
    db.delete(site)
    db.add(AuditLog(user_id=current_user.id, action="delete", resource=f"website:{website_id}", details=site.url))
    db.commit()
