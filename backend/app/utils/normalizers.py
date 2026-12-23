import hashlib
import re
from typing import Optional
from urllib.parse import urlparse

CATEGORY_PATTERNS = [
    ("sql_injection", re.compile(r"sql[-_\s]?inj|sqli|cwe-89", re.I)),
    ("xss", re.compile(r"cross[-_\s]?site[-_\s]?script|xss|cwe-79", re.I)),
    ("command_injection", re.compile(r"command[-_\s]?inj|os[-_\s]?cmd|shell|cwe-78", re.I)),
    ("code_injection", re.compile(r"code[-_\s]?inj|eval|cwe-95|cwe-94", re.I)),
    ("open_redirect", re.compile(r"open[-_\s]?redirect|unvalidated[-_\s]?redirect|cwe-601", re.I)),
    ("path_traversal", re.compile(r"path[-_\s]?trav|directory[-_\s]?trav|lfi|cwe-22|cwe-73", re.I)),
    ("ssrf", re.compile(r"ssrf|server[-_\s]?side[-_\s]?request|cwe-918", re.I)),
    ("csrf", re.compile(r"csrf|anti[-_\s]?csrf|cwe-352", re.I)),
    ("hardcoded_secret", re.compile(r"secret|api[-_\s]?key|hardcoded|password|token|cwe-798", re.I)),
    ("security_misconfig", re.compile(r"header|cors|csp|hsts|cookie|clickjack|x-frame|cwe-693", re.I)),
    ("broken_auth", re.compile(r"auth|jwt|session|cwe-287|cwe-384", re.I)),
    ("weak_crypto", re.compile(r"md5|sha1|des|weak[-_\s]?crypto|ecb|cwe-327", re.I)),
]


CWE_CATEGORY_MAP = {
    "CWE-89": "sql_injection",
    "CWE-79": "xss",
    "CWE-78": "command_injection",
    "CWE-94": "code_injection",
    "CWE-95": "code_injection",
    "CWE-601": "open_redirect",
    "CWE-22": "path_traversal",
    "CWE-73": "path_traversal",
    "CWE-918": "ssrf",
    "CWE-352": "csrf",
    "CWE-798": "hardcoded_secret",
    "CWE-264": "security_misconfig",
    "CWE-693": "security_misconfig",
    "CWE-1021": "security_misconfig",
    "CWE-16": "security_misconfig",
    "CWE-287": "broken_auth",
    "CWE-384": "broken_auth",
    "CWE-327": "weak_crypto",
}

CWE_RE = re.compile(r"CWE-\d+", re.I)


def normalize_category(raw_text: str) -> str:
    text = raw_text or ""
    # Prefer authoritative CWE identifiers over prose keywords (e.g., CSP alerts mentioning "XSS")
    for match in CWE_RE.findall(text):
        key = match.upper()
        if key in CWE_CATEGORY_MAP:
            return CWE_CATEGORY_MAP[key]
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
