import hashlib
import logging
import math
import threading
import time
import uuid
from collections import defaultdict, deque
from fastapi import HTTPException, Request, status
from app.core.config import get_settings

logger = logging.getLogger(__name__)

_AUTH_SENSITIVE_SCOPES = {
    "auth_login",
    "auth_register",
    "auth_refresh",
    "auth_change_password",
    "mfa_enroll",
    "mfa_confirm",
    "mfa_verify",
    "mfa_disable",
    "mfa_regen",
}


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter (used for tests / non-Redis local dev)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, max_requests: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= max_requests:
                retry_after = max(1, int(math.ceil(window_seconds - (now - bucket[0]))))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait before retrying.",
                    headers={"Retry-After": str(retry_after)},
                )
            bucket.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()
_redis_client = None
_redis_url_cached = None


def _get_redis_client():
    global _redis_client, _redis_url_cached
    settings = get_settings()
    if _redis_client is None or _redis_url_cached != settings.REDIS_URL:
        import redis
        _redis_client = redis.from_url(
            settings.REDIS_URL,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
            decode_responses=True,
        )
        _redis_url_cached = settings.REDIS_URL
    return _redis_client


def reset_redis_client() -> None:
    global _redis_client, _redis_url_cached
    _redis_client = None
    _redis_url_cached = None


def get_trusted_client_ip(request: Request) -> str:
    """Extract client IP without blindly trusting spoofed X-Forwarded-For headers."""
    peer_ip = request.client.host if request.client else "unknown"
    trusted = get_settings().trusted_proxy_set
    if peer_ip in trusted:
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            first = xff.split(",")[0].strip()
            if first:
                return first
        xri = request.headers.get("X-Real-IP")
        if xri and xri.strip():
            return xri.strip()
    return peer_ip


def _redis_sliding_window(key: str, max_requests: int, window_seconds: int) -> None:
    client = _get_redis_client()
    now_ms = int(time.time() * 1000)
    cutoff_ms = now_ms - (window_seconds * 1000)
    member = f"{now_ms}:{uuid.uuid4().hex[:8]}"
    rkey = f"ss:rl:{key}"

    pipe = client.pipeline(transaction=True)
    pipe.zremrangebyscore(rkey, 0, cutoff_ms)
    pipe.zcard(rkey)
    pipe.zadd(rkey, {member: now_ms})
    pipe.expire(rkey, window_seconds + 2)
    _, current_count, _, _ = pipe.execute()

    if int(current_count) >= max_requests:
        # Remove the rejected hit so abusive clients cannot stretch window indefinitely
        try:
            client.zrem(rkey, member)
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please wait before retrying.",
            headers={"Retry-After": str(max(1, window_seconds))},
        )


def _hash_identifier(value: str) -> str:
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()[:16]


def enforce_rate_limit(
    request: Request,
    scope: str,
    max_requests: int,
    window_seconds: int,
    *,
    organization_id: int | None = None,
    account_identifier: str | None = None,
) -> None:
    """
    Enforce distributed Redis-backed rate limiting (with org-aware & account-aware keys).
    In production / explicit redis mode, sensitive auth scopes fail closed (HTTP 503)
    if Redis is unavailable.
    """
    settings = get_settings()
    if not settings.RATE_LIMIT_ENABLED:
        return

    keys = [f"{scope}:ip:{get_trusted_client_ip(request)}"]
    if organization_id is not None:
        keys.append(f"{scope}:org:{int(organization_id)}")
    if account_identifier:
        keys.append(f"{scope}:acct:{_hash_identifier(account_identifier)}")

    backend = (settings.RATE_LIMIT_BACKEND or "auto").lower()
    use_redis = backend == "redis" or (backend == "auto" and settings.USE_CELERY_WORKERS)

    if use_redis:
        try:
            for k in keys:
                _redis_sliding_window(k, max_requests=max_requests, window_seconds=window_seconds)
            return
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning("Redis rate limiter unavailable for scope=%s: %s", scope, type(exc).__name__)
            is_strict = (
                backend == "redis"
                or settings.APP_ENV.lower() == "production"
            )
            if is_strict and scope in _AUTH_SENSITIVE_SCOPES and settings.RATE_LIMIT_FAIL_CLOSED_AUTH:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authentication throttling service temporarily unavailable.",
                )
            # Safe fallback to local in-memory limiter for non-strict/dev availability
            for k in keys:
                rate_limiter.check(k, max_requests=max_requests, window_seconds=window_seconds)
            return

    for k in keys:
        rate_limiter.check(k, max_requests=max_requests, window_seconds=window_seconds)
