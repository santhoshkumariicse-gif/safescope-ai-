import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from jwt import InvalidTokenError
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.rate_limit import enforce_rate_limit
from app.core.rls import set_rls_bypass, set_tenant_context
from app.core.security import (
    create_access_token,
    create_mfa_challenge_token,
    decode_mfa_challenge_token,
    generate_csrf_token,
    generate_refresh_token,
    hash_opaque_token,
    hash_password,
    verify_password,
)
from app.models.models import AuditLog, Organization, OrganizationInvite, RefreshToken, User
from app.schemas.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    MFAConfirmRequest,
    MFADisableRequest,
    MFAEnrollRequest,
    MFARegenerateCodesRequest,
    MFAVerifyLoginRequest,
    OrganizationOut,
    RegisterRequest,
    TokenResponse,
    UserOut,
)
from app.services.mfa_service import (
    build_otpauth_uri,
    consume_recovery_code,
    decrypt_mfa_secret_with_meta,
    encrypt_mfa_secret,
    generate_recovery_codes,
    generate_totp_secret,
    verify_totp_code,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:120] or "org"


def _set_auth_cookies(response: Response, raw_refresh_token: str) -> None:
    settings = get_settings()
    max_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    secure_flag = bool(settings.COOKIE_SECURE or settings.APP_ENV.lower() == "production")
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=raw_refresh_token,
        max_age=max_age,
        httponly=True,
        secure=secure_flag,
        samesite=settings.COOKIE_SAMESITE,
        path="/api/v1/auth",
    )
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=generate_csrf_token(),
        max_age=max_age,
        httponly=False,
        secure=secure_flag,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(key=settings.REFRESH_COOKIE_NAME, path="/api/v1/auth")
    response.delete_cookie(key=settings.CSRF_COOKIE_NAME, path="/")


def _issue_session(
    db: Session,
    response: Response,
    user: User,
    family_id: str | None = None,
) -> TokenResponse:
    settings = get_settings()
    raw_refresh = generate_refresh_token()
    now = _utcnow()
    fam = family_id or secrets.token_hex(16)
    rt = RefreshToken(
        user_id=user.id,
        organization_id=user.organization_id,
        family_id=fam,
        token_hash=hash_opaque_token(raw_refresh),
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(rt)
    db.flush()
    _set_auth_cookies(response, raw_refresh)
    access_token = create_access_token(
        user.id,
        user.role,
        organization_id=user.organization_id,
        token_version=user.token_version,
    )
    return TokenResponse(
        access_token=access_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=user,
    )


def _revoke_all_user_refresh_tokens(db: Session, user_id: int) -> None:
    now = _utcnow()
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def _revoke_family(db: Session, family_id: str) -> None:
    now = _utcnow()
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    settings = get_settings()
    enforce_rate_limit(
        request,
        "auth_register",
        settings.AUTH_RATE_LIMIT_PER_MINUTE,
        60,
        account_identifier=payload.email,
    )
    set_rls_bypass(db, reason="auth_register")

    clean_name = payload.full_name.strip()
    if len(clean_name) < 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Full name must contain at least 2 non-whitespace characters.",
        )
    clean_email = payload.email.lower().strip()
    if db.query(User).filter(User.email == clean_email).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    org_name = (payload.organization_name or "").strip()
    invite_token = (payload.invite_token or "").strip()
    is_bootstrap = db.query(User).count() == 0
    now = _utcnow()
    invite_row: OrganizationInvite | None = None

    # ENT-C01 FIX: Public registration NEVER auto-joins an existing Default Organization.
    if invite_token:
        invite_row = (
            db.query(OrganizationInvite)
            .filter(OrganizationInvite.token_hash == hash_opaque_token(invite_token))
            .first()
        )
        if (
            not invite_row
            or invite_row.used_at is not None
            or _as_utc(invite_row.expires_at) <= now
            or not hmac.compare_digest(invite_row.email.lower().strip(), clean_email)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid, expired, or mismatched organization invitation token.",
            )
        org = db.get(Organization, invite_row.organization_id)
        if not org:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invited organization no longer exists.")
        role = invite_row.role
    elif org_name:
        if len(org_name) < 2:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Organization name must contain at least 2 characters.",
            )
        base_slug = _slugify(org_name)
        slug = base_slug
        if db.query(Organization).filter(Organization.slug == slug).first():
            slug = f"{base_slug}-{secrets.token_hex(4)}"
        org = Organization(name=org_name, slug=slug)
        db.add(org)
        db.flush()
        role = "admin"
    elif is_bootstrap:
        org = db.query(Organization).filter(Organization.slug == "default").first()
        if not org:
            org = Organization(name="Default Organization", slug="default")
            db.add(org)
            db.flush()
        role = "admin"
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide organization_name to create a new isolated organization, or a valid invite_token to join an existing organization.",
        )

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
        if invite_row is not None:
            claim = db.execute(
                update(OrganizationInvite)
                .where(OrganizationInvite.id == invite_row.id, OrganizationInvite.used_at.is_(None))
                .values(used_at=now)
            )
            if claim.rowcount != 1:
                db.rollback()
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invitation token has already been used.")
        db.add(
            AuditLog(
                organization_id=org.id,
                user_id=user.id,
                action="register",
                resource=f"user:{user.id}",
                details=f"Role: {role}, org: {org.slug}, invite={bool(invite_row)}",
            )
        )
        token_resp = _issue_session(db, response, user)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )
    db.refresh(user)
    token_resp.user = user
    return token_resp


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    settings = get_settings()
    enforce_rate_limit(
        request,
        "auth_login",
        settings.AUTH_RATE_LIMIT_PER_MINUTE,
        60,
        account_identifier=payload.email,
    )
    set_rls_bypass(db, reason="auth_login")

    clean_email = payload.email.lower().strip()
    user = db.query(User).filter(User.email == clean_email).first()
    now = _utcnow()

    # Uniform generic 401 prevents account enumeration (including for locked/disabled accounts)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    if user.locked_until and _as_utc(user.locked_until) > now:
        db.add(
            AuditLog(
                organization_id=user.organization_id,
                user_id=user.id,
                action="login_blocked_locked",
                resource=f"user:{user.id}",
                details="Login attempt during temporary account lockout",
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    if not verify_password(payload.password, user.password_hash):
        attempts = (user.failed_login_attempts or 0) + 1
        user.failed_login_attempts = attempts
        if attempts >= settings.LOGIN_MAX_FAILED_ATTEMPTS:
            # Temporary cooldown prevents permanent DoS lockout of arbitrary accounts
            user.locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
            user.failed_login_attempts = 0
            db.add(
                AuditLog(
                    organization_id=user.organization_id,
                    user_id=user.id,
                    action="account_temp_locked",
                    resource=f"user:{user.id}",
                    details=f"Temporary lockout for {settings.LOGIN_LOCKOUT_MINUTES}m after failed logins",
                )
            )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    user.failed_login_attempts = 0
    user.locked_until = None
    set_tenant_context(db, user.organization_id)

    if user.mfa_enabled:
        challenge = create_mfa_challenge_token(user.id, user.organization_id, user.token_version)
        db.add(
            AuditLog(
                organization_id=user.organization_id,
                user_id=user.id,
                action="login_mfa_challenge",
                resource=f"user:{user.id}",
                details="Password verified; awaiting MFA challenge",
            )
        )
        db.commit()
        return TokenResponse(mfa_required=True, mfa_challenge_token=challenge)

    db.add(
        AuditLog(
            organization_id=user.organization_id,
            user_id=user.id,
            action="login",
            resource=f"user:{user.id}",
            details="Access and refresh tokens issued",
        )
    )
    token_resp = _issue_session(db, response, user)
    db.commit()
    db.refresh(user)
    token_resp.user = user
    return token_resp


@router.post("/refresh", response_model=TokenResponse)
def refresh_session(request: Request, response: Response, db: Session = Depends(get_db)):
    settings = get_settings()
    enforce_rate_limit(request, "auth_refresh", settings.AUTH_RATE_LIMIT_PER_MINUTE * 2, 60)
    set_rls_bypass(db, reason="auth_refresh_lookup")

    raw_refresh = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    csrf_cookie = request.cookies.get(settings.CSRF_COOKIE_NAME)
    csrf_header = request.headers.get("X-CSRF-Token")
    if not raw_refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh session not found.")
    if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token.")

    token_hash = hash_opaque_token(raw_refresh)
    stored = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if not stored:
        _clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token.")

    now = _utcnow()
    # Reuse detection: if already revoked, revoke entire family immediately
    if stored.revoked_at is not None:
        _revoke_family(db, stored.family_id)
        db.add(
            AuditLog(
                organization_id=stored.organization_id,
                user_id=stored.user_id,
                action="refresh_reuse_detected",
                resource=f"user:{stored.user_id}",
                details="Revoked refresh token family after reuse attempt",
            )
        )
        db.commit()
        _clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token reuse detected. Session revoked.")

    if _as_utc(stored.expires_at) <= now:
        _revoke_family(db, stored.family_id)
        db.commit()
        _clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired.")

    user = db.get(User, stored.user_id)
    if not user or not user.is_active or user.organization_id != stored.organization_id:
        _revoke_family(db, stored.family_id)
        db.commit()
        _clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session is no longer valid.")

    # Atomic conditional revocation ensures concurrent requests cannot both rotate the same token
    claim = db.execute(
        update(RefreshToken)
        .where(RefreshToken.id == stored.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    if claim.rowcount != 1:
        _revoke_family(db, stored.family_id)
        db.commit()
        _clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token already used.")

    set_tenant_context(db, user.organization_id)
    token_resp = _issue_session(db, response, user, family_id=stored.family_id)
    db.commit()
    db.refresh(user)
    token_resp.user = user
    return token_resp


@router.post("/logout")
def logout(
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    current_user.token_version = (current_user.token_version or 1) + 1
    _revoke_all_user_refresh_tokens(db, current_user.id)
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="logout",
            resource=f"user:{current_user.id}",
            details="Access and refresh tokens revoked",
        )
    )
    db.commit()
    _clear_auth_cookies(response)
    return {"status": "logged_out", "tokens_revoked": True}


@router.post("/change-password", response_model=TokenResponse)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_rate_limit(
        request,
        "auth_change_password",
        get_settings().AUTH_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
        account_identifier=current_user.email,
    )
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect.")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="New password must differ from current password.")
    current_user.password_hash = hash_password(payload.new_password)
    current_user.token_version = (current_user.token_version or 1) + 1
    _revoke_all_user_refresh_tokens(db, current_user.id)
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="change_password",
            resource=f"user:{current_user.id}",
            details="Password rotated and prior sessions revoked",
        )
    )
    token_resp = _issue_session(db, response, current_user)
    db.commit()
    db.refresh(current_user)
    token_resp.user = current_user
    return token_resp


# ---- Optional TOTP MFA Endpoints ----

@router.get("/mfa/status")
def mfa_status(current_user: User = Depends(get_current_user)):
    return {
        "mfa_enabled": bool(current_user.mfa_enabled),
        "recovery_codes_remaining": len(current_user.mfa_recovery_codes_hashes or []),
    }


@router.post("/mfa/enroll")
def mfa_enroll(
    payload: MFAEnrollRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_rate_limit(
        request,
        "mfa_enroll",
        get_settings().AUTH_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
        account_identifier=current_user.email,
    )
    if not verify_password(payload.password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Password verification failed.")
    if current_user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is already enabled.")
    secret = generate_totp_secret()
    current_user.mfa_pending_secret_encrypted = encrypt_mfa_secret(
        secret,
        associated_data=f"user:{current_user.id}",
    )
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="mfa_enroll_started",
            resource=f"user:{current_user.id}",
            details="Pending TOTP secret generated",
        )
    )
    db.commit()
    return {
        "secret": secret,
        "otpauth_uri": build_otpauth_uri(secret, current_user.email),
        "note": "Save this secret in your authenticator app now. It will not be shown again.",
    }


@router.post("/mfa/confirm")
def mfa_confirm(
    payload: MFAConfirmRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_rate_limit(
        request,
        "mfa_confirm",
        get_settings().AUTH_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
        account_identifier=current_user.email,
    )
    if not current_user.mfa_pending_secret_encrypted:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No pending MFA enrollment found.")
    aad = f"user:{current_user.id}"
    secret, needs_reenc = decrypt_mfa_secret_with_meta(
        current_user.mfa_pending_secret_encrypted,
        associated_data=aad,
    )
    step = verify_totp_code(secret, payload.code, last_used_step=None)
    if step is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP verification code.")
    plain_codes, hashed_codes = generate_recovery_codes(8)
    current_user.mfa_enabled = True
    current_user.mfa_secret_encrypted = (
        encrypt_mfa_secret(secret, associated_data=aad)
        if needs_reenc
        else current_user.mfa_pending_secret_encrypted
    )
    current_user.mfa_pending_secret_encrypted = None
    current_user.mfa_last_used_step = step
    current_user.mfa_failed_attempts = 0
    current_user.mfa_locked_until = None
    current_user.mfa_recovery_codes_hashes = hashed_codes
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="mfa_enabled",
            resource=f"user:{current_user.id}",
            details="TOTP MFA confirmed and recovery codes generated",
        )
    )
    db.commit()
    return {
        "mfa_enabled": True,
        "recovery_codes": plain_codes,
        "note": "Store these single-use recovery codes securely. They will not be displayed again.",
    }


@router.post("/mfa/verify", response_model=TokenResponse)
def mfa_verify_login(
    payload: MFAVerifyLoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    settings = get_settings()
    enforce_rate_limit(
        request,
        "mfa_verify",
        settings.AUTH_RATE_LIMIT_PER_MINUTE,
        60,
        account_identifier=payload.mfa_challenge_token[:32],
    )
    set_rls_bypass(db, reason="auth_mfa_verify_lookup")
    try:
        claims = decode_mfa_challenge_token(payload.mfa_challenge_token)
        user_id = int(claims["sub"])
        tv = int(claims["tv"])
        org_id = int(claims["org"])
    except (InvalidTokenError, KeyError, ValueError, TypeError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired MFA challenge.")

    user = db.get(User, user_id)
    if (
        not user
        or not user.is_active
        or not user.mfa_enabled
        or not user.mfa_secret_encrypted
        or user.token_version != tv
        or user.organization_id != org_id
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA session.")

    now = _utcnow()
    if user.mfa_locked_until and _as_utc(user.mfa_locked_until) > now:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many failed MFA attempts. Try again later.")

    aad = f"user:{user.id}"
    secret, needs_reenc = decrypt_mfa_secret_with_meta(user.mfa_secret_encrypted, associated_data=aad)
    step = verify_totp_code(secret, payload.code, last_used_step=user.mfa_last_used_step)
    used_recovery = False
    if step is not None:
        user.mfa_last_used_step = step
    else:
        remaining = consume_recovery_code(payload.code, user.mfa_recovery_codes_hashes or [])
        if remaining is None:
            attempts = (user.mfa_failed_attempts or 0) + 1
            user.mfa_failed_attempts = attempts
            if attempts >= settings.MFA_MAX_FAILED_ATTEMPTS:
                user.mfa_locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
                user.mfa_failed_attempts = 0
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or replayed MFA code.")
        user.mfa_recovery_codes_hashes = remaining
        used_recovery = True

    if needs_reenc:
        user.mfa_secret_encrypted = encrypt_mfa_secret(secret, associated_data=aad)

    user.mfa_failed_attempts = 0
    user.mfa_locked_until = None
    set_tenant_context(db, user.organization_id)
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            user_id=user.id,
            action="login_mfa_verified",
            resource=f"user:{user.id}",
            details=f"MFA verified (recovery_code={used_recovery})",
        )
    )
    token_resp = _issue_session(db, response, user)
    db.commit()
    db.refresh(user)
    token_resp.user = user
    return token_resp


@router.post("/mfa/disable", response_model=TokenResponse)
def mfa_disable(
    payload: MFADisableRequest,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not current_user.mfa_enabled or not current_user.mfa_secret_encrypted:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not currently enabled.")
    if not verify_password(payload.password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Password verification failed.")
    aad = f"user:{current_user.id}"
    secret, _ = decrypt_mfa_secret_with_meta(current_user.mfa_secret_encrypted, associated_data=aad)
    step = verify_totp_code(secret, payload.code, last_used_step=current_user.mfa_last_used_step)
    if step is None:
        remaining = consume_recovery_code(payload.code, current_user.mfa_recovery_codes_hashes or [])
        if remaining is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA code.")
    current_user.mfa_enabled = False
    current_user.mfa_secret_encrypted = None
    current_user.mfa_pending_secret_encrypted = None
    current_user.mfa_last_used_step = None
    current_user.mfa_recovery_codes_hashes = []
    current_user.token_version = (current_user.token_version or 1) + 1
    _revoke_all_user_refresh_tokens(db, current_user.id)
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="mfa_disabled",
            resource=f"user:{current_user.id}",
            details="MFA disabled after reauthentication; prior sessions revoked",
        )
    )
    token_resp = _issue_session(db, response, current_user)
    db.commit()
    db.refresh(current_user)
    token_resp.user = current_user
    return token_resp


@router.post("/mfa/recovery-codes/regenerate")
def mfa_regenerate_recovery_codes(
    payload: MFARegenerateCodesRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_rate_limit(
        request,
        "mfa_regen",
        get_settings().AUTH_RATE_LIMIT_PER_MINUTE,
        60,
        organization_id=current_user.organization_id,
        account_identifier=current_user.email,
    )
    if not current_user.mfa_enabled or not current_user.mfa_secret_encrypted:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not currently enabled.")
    if not verify_password(payload.password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Password verification failed.")
    aad = f"user:{current_user.id}"
    secret, _ = decrypt_mfa_secret_with_meta(current_user.mfa_secret_encrypted, associated_data=aad)
    step = verify_totp_code(secret, payload.code, last_used_step=current_user.mfa_last_used_step)
    if step is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or replayed TOTP code.")
    plain_codes, hashed_codes = generate_recovery_codes(8)
    current_user.mfa_last_used_step = step
    current_user.mfa_recovery_codes_hashes = hashed_codes
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="mfa_recovery_regenerated",
            resource=f"user:{current_user.id}",
            details="Replaced single-use recovery codes",
        )
    )
    db.commit()
    return {"recovery_codes": plain_codes}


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
