import re
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.models.models import AuditLog, Repository, User
from app.schemas.schemas import (
    RepoWebhookConfigRequest,
    RepoWebhookProvisionOut,
    RepoWebhookStatusOut,
    RepositoryCreate,
    RepositoryOut,
)
from app.services.webhook_crypto import (
    encrypt_webhook_secret,
    generate_webhook_route_id,
    generate_webhook_secret,
)

router = APIRouter(prefix="/repositories", tags=["Repositories"])
_OWNER_LOGIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,38})$")


def _webhook_aad(org_id: int, repo_id: int) -> str:
    return f"org:{int(org_id)}:repo:{int(repo_id)}"


def _normalize_owner_login(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    if not _OWNER_LOGIN_RE.fullmatch(cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid GitHub owner login format.",
        )
    return cleaned


def _build_webhook_status(repo: Repository) -> dict:
    return {
        "repository_id": repo.id,
        "webhook_active": bool(repo.webhook_active and repo.webhook_route_id and repo.webhook_secret_encrypted),
        "webhook_route_id": repo.webhook_route_id,
        "webhook_path": f"/api/v1/webhooks/github/{repo.webhook_route_id}" if repo.webhook_route_id else None,
        "github_repo_id": repo.github_repo_id,
        "github_owner_login": repo.github_owner_login,
        "has_previous_secret": bool(repo.webhook_previous_secret_encrypted),
    }


@router.get("", response_model=list[RepositoryOut])
def list_repositories(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(Repository)
        .filter(Repository.organization_id == current_user.organization_id)
        .order_by(Repository.created_at.desc())
        .offset(offset)
        .limit(limit)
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
    owner_login = _normalize_owner_login(payload.github_owner_login)
    local_path = payload.local_path.strip() if payload.local_path else None
    if local_path:
        from app.services.sast_service import resolve_safe_repo_path
        try:
            resolve_safe_repo_path(local_path, organization_id=current_user.organization_id)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    repo = Repository(
        organization_id=current_user.organization_id,
        name=payload.name.strip(),
        github_url=payload.github_url.strip(),
        github_repo_id=payload.github_repo_id,
        github_owner_login=owner_login,
        local_path=local_path,
        default_branch=payload.default_branch.strip(),
        is_active=True,
        is_authorized=True,
        owner_id=current_user.id,
    )
    db.add(repo)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A repository with that GitHub repository ID is already registered in this organization.",
        )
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


@router.get("/{repo_id}/webhook", response_model=RepoWebhookStatusOut)
def get_repository_webhook_status(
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
    return RepoWebhookStatusOut(**_build_webhook_status(repo))


@router.post("/{repo_id}/webhook", response_model=RepoWebhookProvisionOut)
def configure_repository_webhook(
    repo_id: int,
    payload: RepoWebhookConfigRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    repo = (
        db.query(Repository)
        .filter(Repository.id == repo_id, Repository.organization_id == current_user.organization_id)
        .first()
    )
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    if not repo.is_active:
        raise HTTPException(status_code=400, detail="Cannot configure webhook on an inactive repository.")

    if payload.github_repo_id is not None:
        repo.github_repo_id = payload.github_repo_id
    if payload.github_owner_login is not None:
        repo.github_owner_login = _normalize_owner_login(payload.github_owner_login)

    if not repo.webhook_route_id:
        repo.webhook_route_id = generate_webhook_route_id()

    raw_secret = generate_webhook_secret()
    repo.webhook_previous_secret_encrypted = None
    repo.webhook_secret_encrypted = encrypt_webhook_secret(
        raw_secret,
        associated_data=_webhook_aad(repo.organization_id, repo.id),
    )
    repo.webhook_active = True
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="That GitHub repository ID is already bound to another repository in this organization.",
        )

    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="webhook_configure",
            resource=f"repo:{repo.id}",
            details=f"route_id={repo.webhook_route_id}, github_repo_id={repo.github_repo_id}",
        )
    )
    db.commit()
    db.refresh(repo)
    return RepoWebhookProvisionOut(**_build_webhook_status(repo), webhook_secret=raw_secret)


@router.post("/{repo_id}/webhook/rotate", response_model=RepoWebhookProvisionOut)
def rotate_repository_webhook_secret(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    repo = (
        db.query(Repository)
        .filter(Repository.id == repo_id, Repository.organization_id == current_user.organization_id)
        .first()
    )
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    if not repo.webhook_active or not repo.webhook_route_id:
        raise HTTPException(status_code=400, detail="Repository webhook is not configured.")

    raw_secret = generate_webhook_secret()
    repo.webhook_previous_secret_encrypted = repo.webhook_secret_encrypted
    repo.webhook_secret_encrypted = encrypt_webhook_secret(
        raw_secret,
        associated_data=_webhook_aad(repo.organization_id, repo.id),
    )
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="webhook_rotate",
            resource=f"repo:{repo.id}",
            details=f"route_id={repo.webhook_route_id}",
        )
    )
    db.commit()
    db.refresh(repo)
    return RepoWebhookProvisionOut(**_build_webhook_status(repo), webhook_secret=raw_secret)


@router.post("/{repo_id}/webhook/revoke", response_model=RepoWebhookStatusOut)
def revoke_repository_webhook(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    repo = (
        db.query(Repository)
        .filter(Repository.id == repo_id, Repository.organization_id == current_user.organization_id)
        .first()
    )
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    old_route = repo.webhook_route_id
    repo.webhook_active = False
    repo.webhook_route_id = None
    repo.webhook_secret_encrypted = None
    repo.webhook_previous_secret_encrypted = None
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="webhook_revoke",
            resource=f"repo:{repo.id}",
            details=f"revoked_route={old_route}",
        )
    )
    db.commit()
    db.refresh(repo)
    return RepoWebhookStatusOut(**_build_webhook_status(repo))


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
