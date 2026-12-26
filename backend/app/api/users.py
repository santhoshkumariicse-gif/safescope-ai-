from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from app.core.config import get_settings
from app.core.rate_limit import enforce_rate_limit
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.deps import require_roles
from app.core.security import generate_invite_token, hash_opaque_token, hash_password
from app.models.models import AuditLog, OrganizationInvite, User
from app.schemas.schemas import (
    AuditLogOut,
    InviteCreateRequest,
    InviteCreatedOut,
    InviteOut,
    RoleUpdateRequest,
    UserCreateRequest,
    UserOut,
    UserStatusUpdateRequest,
)

router = APIRouter(prefix="/users", tags=["Users & RBAC"])


@router.get("", response_model=list[UserOut])
def list_users(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    return (
        db.query(User)
        .filter(User.organization_id == admin.organization_id)
        .order_by(User.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_org_user(
    payload: UserCreateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    clean_name = payload.full_name.strip()
    if len(clean_name) < 2:
        raise HTTPException(status_code=400, detail="Full name must contain at least 2 non-whitespace characters.")
    clean_email = payload.email.lower().strip()
    if db.query(User).filter(User.email == clean_email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    user = User(
        organization_id=admin.organization_id,
        full_name=clean_name,
        email=clean_email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        token_version=1,
        is_active=True,
    )
    db.add(user)
    try:
        db.flush()
        db.add(
            AuditLog(
                organization_id=admin.organization_id,
                user_id=admin.id,
                action="create_user",
                resource=f"user:{user.id}",
                details=f"Created {clean_email} with role {payload.role}",
            )
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    db.refresh(user)
    return user


@router.patch("/{user_id}/role", response_model=UserOut)
def update_user_role(
    user_id: int,
    payload: RoleUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    target = (
        db.query(User)
        .filter(User.id == user_id, User.organization_id == admin.organization_id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    old_role = target.role
    if old_role == "admin" and payload.role != "admin":
        active_admins = (
            db.query(User)
            .filter(
                User.organization_id == admin.organization_id,
                User.role == "admin",
                User.is_active.is_(True),
            )
            .count()
        )
        if active_admins <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot demote the last active administrator account.",
            )
    target.role = payload.role
    db.add(
        AuditLog(
            organization_id=admin.organization_id,
            user_id=admin.id,
            action="role_update",
            resource=f"user:{target.id}",
            details=f"{old_role} -> {payload.role}",
        )
    )
    db.commit()
    db.refresh(target)
    return target


@router.patch("/{user_id}/status", response_model=UserOut)
def update_user_status(
    user_id: int,
    payload: UserStatusUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    target = (
        db.query(User)
        .filter(User.id == user_id, User.organization_id == admin.organization_id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if not payload.is_active and target.role == "admin" and target.is_active:
        active_admins = (
            db.query(User)
            .filter(
                User.organization_id == admin.organization_id,
                User.role == "admin",
                User.is_active.is_(True),
            )
            .count()
        )
        if active_admins <= 1:
            raise HTTPException(status_code=400, detail="Cannot disable the last active administrator account.")
    target.is_active = payload.is_active
    if not payload.is_active:
        target.token_version = (target.token_version or 1) + 1
    db.add(
        AuditLog(
            organization_id=admin.organization_id,
            user_id=admin.id,
            action="status_update",
            resource=f"user:{target.id}",
            details=f"is_active={payload.is_active}",
        )
    )
    db.commit()
    db.refresh(target)
    return target


@router.get("/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    return (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == admin.organization_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )


@router.get("/invites", response_model=list[InviteOut])
def list_org_invites(
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    return (
        db.query(OrganizationInvite)
        .filter(OrganizationInvite.organization_id == admin.organization_id)
        .order_by(OrganizationInvite.created_at.desc())
        .limit(100)
        .all()
    )


@router.post("/invites", response_model=InviteCreatedOut, status_code=status.HTTP_201_CREATED)
def create_org_invite(
    payload: InviteCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    enforce_rate_limit(
        request,
        "org_invite",
        get_settings().AUTH_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=admin.organization_id,
    )
    clean_email = payload.email.lower().strip()
    raw_token = generate_invite_token()
    invite = OrganizationInvite(
        organization_id=admin.organization_id,
        email=clean_email,
        role=payload.role,
        token_hash=hash_opaque_token(raw_token),
        created_by_id=admin.id,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=payload.expires_hours),
    )
    db.add(invite)
    db.flush()
    db.add(
        AuditLog(
            organization_id=admin.organization_id,
            user_id=admin.id,
            action="create_invite",
            resource=f"invite:{invite.id}",
            details=f"Invited {clean_email} as {payload.role}",
        )
    )
    db.commit()
    db.refresh(invite)
    return InviteCreatedOut(
        id=invite.id,
        email=invite.email,
        role=invite.role,
        expires_at=invite.expires_at,
        used_at=invite.used_at,
        created_at=invite.created_at,
        invite_token=raw_token,
    )
