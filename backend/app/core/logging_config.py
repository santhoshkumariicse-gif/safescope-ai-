import json
import logging
import re
import sys
from datetime import datetime, timezone
from app.core.request_context import get_request_id

_REDACT_PATTERNS = [
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(ssinv_)[A-Za-z0-9\-_]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(apikey=)[^&\s\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(postgresql\+psycopg://[^:\s/]+:)[^@\s]+(@)"), r"\1[REDACTED]\2"),
    (
        re.compile(
            r"(?i)(\"?(?:password|current_password|new_password|access_token|refresh_token|"
            r"mfa_challenge_token|mfa_secret|secret|recovery_code|authorization|"
            r"secret_key|mfa_encryption_key|github_webhook_secret|github_token|"
            r"postgres_password|app_db_password|zap_api_key)\"?\s*[:=]\s*\"?)([^\"',\s}]+)"
        ),
        r"\1[REDACTED]",
    ),
]


def redact_secrets(text: str) -> str:
    if not text:
        return text
    cleaned = text
    for pattern, repl in _REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


class SecretRedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = get_request_id()
        try:
            msg = record.getMessage()
            record.msg = redact_secrets(msg)
            record.args = ()
        except Exception:
            pass
        return True


class StructuredJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": getattr(record, "request_id", get_request_id()),
            "message": redact_secrets(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=True)


def setup_logging(level: str = "INFO", log_format: str = "json") -> None:
    log_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(SecretRedactingFilter())
    if (log_format or "json").lower() == "json":
        handler.setFormatter(StructuredJsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s | %(levelname)-8s | req=%(request_id)s | %(name)s | %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(log_level)
    root.addHandler(handler)

    logging.getLogger("uvicorn.access").setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
