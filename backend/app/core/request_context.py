import re
import uuid
from contextvars import ContextVar

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_request_id_var: ContextVar[str] = ContextVar("safescope_request_id", default="-")


def validate_or_create_request_id(candidate: str | None) -> str:
    if candidate and _REQUEST_ID_RE.fullmatch(candidate.strip()):
        return candidate.strip()
    return uuid.uuid4().hex


def set_request_id(request_id: str) -> str:
    clean = validate_or_create_request_id(request_id)
    _request_id_var.set(clean)
    return clean


def get_request_id() -> str:
    return _request_id_var.get()
