from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Any, Dict, Optional
import bcrypt
import jwt
from app.core.config import get_settings

ALLOWED_JWT_ALGORITHMS = {"HS256"}


def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


def hash_opaque_token(raw_token: str) -> str:
    """Return SHA-256 hex digest for storing high-entropy random tokens safely at rest."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def generate_invite_token() -> str:
    return f"ssinv_{secrets.token_urlsafe(32)}"


def _resolve_jwt_algorithm() -> str:
    alg = get_settings().JWT_ALGORITHM.upper()
    if alg not in ALLOWED_JWT_ALGORITHMS:
        raise ValueError(f"Unsupported JWT algorithm configured: {alg}")
    return alg


def create_access_token(
    subject: str | int,
    role: str,
    organization_id: int,
    token_version: int,
    expires_minutes: Optional[int] = None,
) -> str:
    if organization_id is None:
        raise ValueError("organization_id is required when issuing access tokens.")
    settings = get_settings()
    alg = _resolve_jwt_algorithm()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=expires_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload: Dict[str, Any] = {
        "sub": str(subject),
        "role": role,
        "org": int(organization_id),
        "tv": int(token_version),
        "typ": "access",
        "jti": secrets.token_hex(16),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=alg)


def create_mfa_challenge_token(
    subject: str | int,
    organization_id: int,
    token_version: int,
    expires_minutes: int = 5,
) -> str:
    settings = get_settings()
    alg = _resolve_jwt_algorithm()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=expires_minutes)
    payload: Dict[str, Any] = {
        "sub": str(subject),
        "org": int(organization_id),
        "tv": int(token_version),
        "typ": "mfa_challenge",
        "jti": secrets.token_hex(16),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=alg)


def decode_access_token(token: str) -> Dict[str, Any]:
    settings = get_settings()
    alg = _resolve_jwt_algorithm()
    return jwt.decode(
        token,
        settings.SECRET_KEY,
        algorithms=[alg],
        options={"require": ["sub", "exp", "iat", "tv", "org", "typ", "jti"]},
    )


def decode_mfa_challenge_token(token: str) -> Dict[str, Any]:
    payload = decode_access_token(token)
    if payload.get("typ") != "mfa_challenge":
        raise jwt.InvalidTokenError("Invalid token type for MFA verification.")
    return payload
