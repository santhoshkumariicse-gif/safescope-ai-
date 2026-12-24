from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.deps import require_roles
from app.models.models import AuditLog, User
from app.schemas.schemas import RoleUpdateRequest, UserOut

router = APIRouter(prefix="/users", tags=["Users & RBAC"])


@router.get("", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin")),
):
    return db.query(User).order_by(User.created_at.desc()).all()


@router.patch("/{user_id}/role", response_model=UserOut)
def update_user_role(
    user_id: int,
    payload: RoleUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    old_role = target.role
    if old_role == "admin" and payload.role != "admin":
        active_admins = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).count()
        if active_admins <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot demote the last active administrator account.",
            )
    target.role = payload.role
    db.add(
        AuditLog(
            user_id=admin.id,
            action="role_update",
            resource=f"user:{target.id}",
            details=f"{old_role} -> {payload.role}",
        )
    )
    db.commit()
    db.refresh(target)
    return target
