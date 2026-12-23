import hashlib
import re
from typing import Optional
from urllib.parse import urlparse

CATEGORY_PATTERNS = [
    ("sql_injection", re.compile(r"sql[-_\s]?inj|sqli|cwe-89", re.I)),
    ("xss", re.compile(r"cross[-_\s]?site[-_\s]?script|xss|cwe-79", re.I)),
    ("command_injection", re.compile(r"command[-_\s]?inj|os[-_\s]?cmd|shell|cwe-78", re.I)),
    ("path_traversal", re.compile(r"path[-_\s]?trav|directory[-_\s]?trav|lfi|cwe-22", re.I)),
    ("ssrf", re.compile(r"ssrf|server[-_\s]?side[-_\s]?request|cwe-918", re.I)),
    ("csrf", re.compile(r"csrf|anti[-_\s]?csrf|cwe-352", re.I)),
    ("hardcoded_secret", re.compile(r"secret|api[-_\s]?key|hardcoded|password|token|cwe-798", re.I)),
    ("security_misconfig", re.compile(r"header|cors|csp|hsts|cookie|clickjack|x-frame|cwe-693", re.I)),
    ("broken_auth", re.compile(r"auth|jwt|session|cwe-287|cwe-384", re.I)),
    ("weak_crypto", re.compile(r"md5|sha1|des|weak[-_\s]?crypto|ecb|cwe-327", re.I)),
]


def normalize_category(raw_text: str) -> str:
    text = raw_text or ""
    for cat, pattern in CATEGORY_PATTERNS:
        if pattern.search(text):
            return cat
    return "other"


def normalize_severity(raw_severity: Optional[str]) -> str:
    val = (raw_severity or "info").strip().lower()
    mapping = {
        "critical": "critical",
        "error": "high",
        "high": "high",
        "warning": "medium",
        "medium": "medium",
        "warn": "medium",
        "low": "low",
        "info": "info",
        "informational": "info",
    }
    return mapping.get(val, "info")


def extract_endpoint_path(url_or_path: Optional[str]) -> str:
    if not url_or_path:
        return ""
    if url_or_path.startswith("http://") or url_or_path.startswith("https://"):
        parsed = urlparse(url_or_path)
        return parsed.path.lower().rstrip("/")
    return url_or_path.split("?", 1)[0].lower().rstrip("/")


def compute_fingerprint(
    source: str,
    rule_id: str,
    file_path: Optional[str] = None,
    line_number: Optional[int] = None,
    endpoint: Optional[str] = None,
    parameter: Optional[str] = None,
) -> str:
    parts = [
        source.strip().lower(),
        rule_id.strip().lower(),
        (file_path or "").replace("\\", "/").strip().lower(),
        str(line_number or ""),
        extract_endpoint_path(endpoint),
        (parameter or "").strip().lower(),
    ]
    raw = "|".join(parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
