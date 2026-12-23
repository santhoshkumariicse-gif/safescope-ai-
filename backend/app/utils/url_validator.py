import ipaddress
import socket
from urllib.parse import urlparse
from typing import Tuple

BLOCKED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
}

LOCAL_LAB_HOSTNAMES = {"localhost", "127.0.0.1", "juice-shop", "webgoat"}


def validate_target_url(
    url: str,
    allow_local_testing_targets: bool = False,
) -> Tuple[bool, str]:
    """
    Validate a DAST target URL to defend against SSRF, unsafe schemes,
    cloud metadata endpoints, and private/loopback IP access.
    """
    if not url or not isinstance(url, str):
        return False, "URL must be a non-empty string."

    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        return False, "Only http and https URL schemes are allowed."
    if not parsed.hostname:
        return False, "URL must contain a valid hostname."
    if parsed.username or parsed.password:
        return False, "Embedded credentials in URLs are not permitted."

    host = parsed.hostname.lower().strip(".")
    if host in BLOCKED_HOSTNAMES:
        return False, "Target hostname is explicitly blocked (cloud metadata protection)."

    if allow_local_testing_targets and host in LOCAL_LAB_HOSTNAMES:
        return True, "Allowed local lab testing target."

    # Check if host is directly an IP literal
    try:
        ip_obj = ipaddress.ip_address(host)
        return _check_ip(ip_obj)
    except ValueError:
        pass

    # Resolve hostname DNS carefully (best effort; blocks private targets when resolvable)
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        for info in infos:
            resolved_ip = info[4][0]
            ip_obj = ipaddress.ip_address(resolved_ip)
            ok, reason = _check_ip(ip_obj)
            if not ok:
                return False, f"Hostname resolved to blocked address ({resolved_ip}): {reason}"
    except socket.gaierror:
        # DNS may be unavailable in isolated dev/test environments; allow syntactically valid public hosts
        # Actual runtime scanner will re-check resolution before sending requests.
        if host.endswith(".local") or host.endswith(".internal"):
            return False, "Internal/local domain names are blocked."

    return True, "URL validated."


def _check_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Tuple[bool, str]:
    if ip_obj.is_loopback:
        return False, "Loopback IP addresses are blocked (SSRF protection)."
    if ip_obj.is_private:
        return False, "Private IP ranges (RFC1918/ULA) are blocked (SSRF protection)."
    if ip_obj.is_link_local:
        return False, "Link-local IP addresses (including cloud metadata) are blocked."
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return False, "Reserved/unspecified IP addresses are blocked."
    return True, "Public IP allowed."
