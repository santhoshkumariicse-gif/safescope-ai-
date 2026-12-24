from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.models.models import AuditLog, Repository, User
from app.schemas.schemas import RepositoryCreate, RepositoryOut

router = APIRouter(prefix="/repositories", tags=["Repositories"])


@router.get("", response_model=list[RepositoryOut])
def list_repositories(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(Repository)
        .filter(Repository.organization_id == current_user.organization_id)
        .order_by(Repository.created_at.desc())
        .all()
    )


@router.post("", response_model=RepositoryOut, status_code=status.HTTP_201_CREATED)
def create_repository(
    payload: RepositoryCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    if not payload.is_authorized:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit authorization confirmation is required before adding a repository.",
        )
    parsed_url = urlparse(payload.github_url.strip())
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Repository URL must be a valid http or https URL.",
        )
    repo = Repository(
        organization_id=current_user.organization_id,
        name=payload.name.strip(),
        github_url=payload.github_url.strip(),
        local_path=payload.local_path.strip() if payload.local_path else None,
        default_branch=payload.default_branch.strip(),
        is_authorized=True,
        owner_id=current_user.id,
    )
    db.add(repo)
    db.flush()
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="create",
            resource=f"repo:{repo.id}",
            details=repo.name,
        )
    )
    db.commit()
    db.refresh(repo)
    return repo


@router.delete("/{repo_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_repository(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    repo = (
        db.query(Repository)
        .filter(Repository.id == repo_id, Repository.organization_id == current_user.organization_id)
        .first()
    )
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    db.delete(repo)
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="delete",
            resource=f"repo:{repo_id}",
            details=repo.name,
        )
    )
    db.commit()
