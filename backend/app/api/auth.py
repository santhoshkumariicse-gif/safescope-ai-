import re
import secrets
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.rate_limit import enforce_rate_limit
from app.core.security import create_access_token, hash_password, verify_password
from app.models.models import AuditLog, Organization, User
from app.schemas.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    OrganizationOut,
    RegisterRequest,
    TokenResponse,
    UserOut,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:120] or "org"


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    enforce_rate_limit(request, "auth_register", settings.AUTH_RATE_LIMIT_PER_MINUTE, 60)

    clean_name = payload.full_name.strip()
    if len(clean_name) < 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Full name must contain at least 2 non-whitespace characters.",
        )
    clean_email = payload.email.lower().strip()
    existing = db.query(User).filter(User.email == clean_email).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    org_name = (payload.organization_name or "").strip()
    is_first_user = db.query(User).count() == 0
    if org_name:
        base_slug = _slugify(org_name)
        slug = base_slug
        if db.query(Organization).filter(Organization.slug == slug).first():
            slug = f"{base_slug}-{secrets.token_hex(3)}"
        org = Organization(name=org_name, slug=slug)
        db.add(org)
        db.flush()
        role = "admin"
    else:
        org = db.query(Organization).filter(Organization.slug == "default").first()
        if not org:
            org = Organization(name="Default Organization", slug="default")
            db.add(org)
            db.flush()
        role = "admin" if is_first_user else "analyst"

    user = User(
        organization_id=org.id,
        full_name=clean_name,
        email=clean_email,
        password_hash=hash_password(payload.password),
        role=role,
        token_version=1,
        is_active=True,
    )
    db.add(user)
    try:
        db.flush()
        db.add(
            AuditLog(
                organization_id=org.id,
                user_id=user.id,
                action="register",
                resource="user",
                details=f"Role: {role}, org: {org.slug}",
            )
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )
    db.refresh(user)

    token = create_access_token(user.id, user.role, organization_id=user.organization_id, token_version=user.token_version)
    return TokenResponse(access_token=token, user=user)


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    enforce_rate_limit(request, "auth_login", settings.AUTH_RATE_LIMIT_PER_MINUTE, 60)

    user = db.query(User).filter(User.email == payload.email.lower().strip()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account is disabled.",
        )
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            user_id=user.id,
            action="login",
            resource="user",
            details="JWT issued",
        )
    )
    db.commit()
    token = create_access_token(user.id, user.role, organization_id=user.organization_id, token_version=user.token_version)
    return TokenResponse(access_token=token, user=user)


@router.post("/logout")
def logout(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    current_user.token_version = (current_user.token_version or 1) + 1
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="logout",
            resource=f"user:{current_user.id}",
            details="Session tokens revoked",
        )
    )
    db.commit()
    return {"status": "logged_out", "tokens_revoked": True}


@router.post("/change-password", response_model=TokenResponse)
def change_password(
    payload: ChangePasswordRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect.")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="New password must differ from current password.")
    current_user.password_hash = hash_password(payload.new_password)
    current_user.token_version = (current_user.token_version or 1) + 1
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="change_password",
            resource=f"user:{current_user.id}",
            details="Password rotated and prior tokens revoked",
        )
    )
    db.commit()
    db.refresh(current_user)
    token = create_access_token(
        current_user.id,
        current_user.role,
        organization_id=current_user.organization_id,
        token_version=current_user.token_version,
    )
    return TokenResponse(access_token=token, user=current_user)


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)):
    return current_user


@router.get("/organization", response_model=OrganizationOut)
def current_organization(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org = db.get(Organization, current_user.organization_id) if current_user.organization_id else None
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found.")
    return org
