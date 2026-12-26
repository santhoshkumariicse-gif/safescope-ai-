"""
Real external website ownership verification (DNS TXT & IP-pinned HTTP .well-known)
with strict SSRF, DNS-rebinding, redirect, scheme, port, and TLS protections.

Never trusts self-echoed tokens for public/staging websites.
Never disables TLS certificate verification.
Never logs full verification tokens.
"""
import hmac
import http.client
import ipaddress
import re
import socket
import ssl
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlparse
import dns.exception
import dns.resolver

DNS_TXT_PREFIX = "_safescope-verify"
WELL_KNOWN_PATH = "/.well-known/safescope-verification"

_ALLOWED_SCHEMES = {"http", "https"}
_STANDARD_PORTS = {"http": 80, "https": 443}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain", ".home.arpa")
_BLOCKED_EXACT_HOSTS = {"localhost", "metadata.google.internal", "metadata.goog", "metadata"}
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _check_single_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Tuple[bool, str]:
    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) before checks
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _check_single_ip(ip_obj.ipv4_mapped)
    if ip_obj in _METADATA_IPS:
        return False, "Cloud metadata destination is prohibited."
    if ip_obj.is_loopback:
        return False, "Loopback IP destination is prohibited."
    if ip_obj.is_private:
        return False, "Private IP destination is prohibited."
    if ip_obj.is_link_local:
        return False, "Link-local IP destination is prohibited."
    if ip_obj.is_multicast:
        return False, "Multicast IP destination is prohibited."
    if ip_obj.is_reserved:
        return False, "Reserved IP destination is prohibited."
    if ip_obj.is_unspecified:
        return False, "Unspecified IP destination is prohibited."
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return False, "Carrier-grade NAT (RFC6598) IP destination is prohibited."
    return True, "public"


def normalize_and_validate_origin(url: str) -> Tuple[str, str, int]:
    """
    Validate and normalize a website URL into (scheme, ascii_hostname, port).
    Rejects IP literals, embedded credentials, fragments, nonstandard ports,
    localhost, and internal domains.
    """
    if not url or not isinstance(url, str):
        raise ValueError("URL must be a non-empty string.")
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError("Only http and https URL schemes are permitted.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in URLs are prohibited.")
    if parsed.fragment:
        raise ValueError("URL fragments are not permitted.")
    if not parsed.hostname:
        raise ValueError("URL must include a valid hostname.")

    port = parsed.port if parsed.port is not None else _STANDARD_PORTS[scheme]
    if port != _STANDARD_PORTS[scheme]:
        raise ValueError(f"Nonstandard port {port} is prohibited for {scheme} verification.")

    raw_host = parsed.hostname.strip().rstrip(".").lower()
    # Reject IP literals (IPv4 or IPv6)
    try:
        ipaddress.ip_address(raw_host)
        raise ValueError("IP literals are not permitted for external ownership verification.")
    except ValueError as exc:
        if "not permitted" in str(exc):
            raise

    if raw_host in _BLOCKED_EXACT_HOSTS or any(raw_host.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise ValueError("Local or internal hostnames are prohibited.")

    try:
        ascii_host = raw_host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized hostname.") from exc

    if len(ascii_host) > 253 or "." not in ascii_host:
        raise ValueError("Hostname must be a valid fully qualified domain name.")
    for label in ascii_host.split("."):
        if not _HOSTNAME_LABEL_RE.fullmatch(label):
            raise ValueError("Hostname contains invalid DNS label characters.")
    return scheme, ascii_host, port


def resolve_and_validate_public_ips(hostname: str, port: int) -> List[str]:
    """
    Resolve A and AAAA addresses and reject the hostname if ANY returned address
    is prohibited (mixed-answer protection against SSRF / DNS rebinding).
    """
    try:
        infos = socket.getaddrinfo(hostname, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as exc:
        raise ValueError("DNS resolution failed for target hostname.") from exc

    if not infos:
        raise ValueError("DNS resolution returned no addresses.")

    validated: List[str] = []
    for info in infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ValueError("Invalid IP returned by DNS resolver.") from exc
        ok, reason = _check_single_ip(ip_obj)
        if not ok:
            raise ValueError(f"Prohibited destination IP resolved: {reason}")
        if ip_str not in validated:
            validated.append(ip_str)
    if not validated:
        raise ValueError("No valid public IP addresses resolved.")
    return validated


def _matches_expected_txt(raw_value: str, expected_token: str) -> bool:
    clean = (raw_value or "").strip()
    if hmac.compare_digest(clean, expected_token):
        return True
    if hmac.compare_digest(clean, f"safescope-verification={expected_token}"):
        return True
    return False


def verify_dns_txt_challenge(
    hostname: str,
    expected_token: str,
    *,
    timeout: float = 3.0,
    lifetime: float = 5.0,
    resolver: Optional[dns.resolver.Resolver] = None,
) -> Tuple[bool, str]:
    """
    Query exact `_safescope-verify.<hostname>` TXT records (never parent domain or wildcard).
    Returns (verified, sanitized_message). Never treats errors/timeouts as success.
    """
    try:
        _, norm_host, _ = normalize_and_validate_origin(f"https://{hostname}")
        # Validate target hostname does not resolve to prohibited internal/private IPs
        resolve_and_validate_public_ips(norm_host, 443)
    except ValueError as exc:
        return False, str(exc)

    record_name = f"{DNS_TXT_PREFIX}.{norm_host}"
    res = resolver if resolver is not None else dns.resolver.Resolver(configure=True)
    res.timeout = timeout
    res.lifetime = lifetime

    try:
        answers = res.resolve(record_name, "TXT")
    except dns.resolver.NXDOMAIN:
        return False, "DNS TXT record was not found (NXDOMAIN)."
    except dns.resolver.NoAnswer:
        return False, "No TXT records exist at the verification hostname."
    except dns.exception.Timeout:
        return False, "DNS lookup timed out."
    except (dns.resolver.YXDOMAIN, dns.resolver.NoNameservers, dns.exception.DNSException):
        return False, "DNS resolver failed to verify TXT record (SERVFAIL or lookup error)."

    for rdata in answers:
        parts = []
        for s in getattr(rdata, "strings", ()):
            parts.append(s.decode("utf-8", errors="ignore") if isinstance(s, (bytes, bytearray)) else str(s))
        txt_val = "".join(parts)
        if _matches_expected_txt(txt_val, expected_token):
            return True, "DNS TXT record verified."
    return False, "Expected verification token was not found in exact DNS TXT records."


def _pinned_http_get(
    scheme: str,
    hostname: str,
    port: int,
    pinned_ip: str,
    path: str,
    *,
    timeout: float,
    max_bytes: int,
) -> Tuple[int, dict, bytes]:
    """
    Connect directly to `pinned_ip` (preventing DNS rebinding) while preserving
    HTTP Host header, TLS SNI, and full CA + hostname certificate verification.
    """
    raw_sock = socket.create_connection((pinned_ip, port), timeout=timeout)
    sock = raw_sock
    conn: http.client.HTTPConnection | None = None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
            conn = http.client.HTTPSConnection(hostname, port=port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(hostname, port=port, timeout=timeout)
        conn.sock = sock
        conn.request(
            "GET",
            path,
            headers={
                "Host": hostname,
                "User-Agent": "SafeScope-AI-Ownership-Verifier/2.0",
                "Accept": "text/plain",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        status_code = resp.status
        headers = {k.lower(): v for k, v in resp.getheaders()}
        # Read strictly bounded max_bytes + 1 to detect oversized responses safely
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("Verification response exceeded maximum allowed size.")
        return status_code, headers, data
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        else:
            try:
                sock.close()
            except Exception:
                pass


def verify_http_well_known_challenge(
    origin_url: str,
    expected_token: str,
    *,
    timeout: float = 5.0,
    max_bytes: int = 4096,
    allow_redirects: bool = False,
    max_redirects: int = 3,
) -> Tuple[bool, str]:
    """
    Fetch `<origin>/.well-known/safescope-verification` using IP-pinned sockets
    to defeat DNS rebinding. Rejects redirects by default; if allow_redirects=True,
    every hop is independently validated against all SSRF & TLS rules.
    """
    try:
        scheme, hostname, port = normalize_and_validate_origin(origin_url)
    except ValueError as exc:
        return False, str(exc)

    visited = set()
    cur_scheme, cur_host, cur_port, cur_path = scheme, hostname, port, WELL_KNOWN_PATH

    for hop in range(max_redirects + 1):
        hop_key = (cur_scheme, cur_host, cur_port, cur_path)
        if hop_key in visited:
            return False, "Redirect loop detected during verification."
        visited.add(hop_key)

        try:
            ips = resolve_and_validate_public_ips(cur_host, cur_port)
        except ValueError as exc:
            return False, str(exc)

        pinned_ip = ips[0]
        try:
            status_code, headers, body = _pinned_http_get(
                cur_scheme,
                cur_host,
                cur_port,
                pinned_ip,
                cur_path,
                timeout=timeout,
                max_bytes=max_bytes,
            )
        except ssl.SSLCertVerificationError:
            return False, "TLS certificate verification failed."
        except ssl.SSLError:
            return False, "TLS handshake failed during verification."
        except socket.timeout:
            return False, "HTTP verification request timed out."
        except ValueError as exc:
            return False, str(exc)
        except OSError:
            return False, "Failed to connect to target website."

        # Reject responses coming from SafeScope's own API
        if "x-request-id" in headers and headers.get("content-type", "").lower().startswith("application/json"):
            return False, "Self-hosted API response is not valid ownership proof."

        if status_code in _REDIRECT_STATUSES:
            if not allow_redirects:
                return False, "HTTP redirects are rejected during ownership verification."
            loc = headers.get("location")
            if not loc:
                return False, "Redirect response missing Location header."
            next_url = urljoin(f"{cur_scheme}://{cur_host}{cur_path}", loc)
            try:
                next_scheme, next_host, next_port = normalize_and_validate_origin(next_url)
            except ValueError as exc:
                return False, f"Redirect target rejected: {exc}"
            parsed_next = urlparse(next_url)
            cur_scheme, cur_host, cur_port = next_scheme, next_host, next_port
            cur_path = parsed_next.path or WELL_KNOWN_PATH
            continue

        if status_code != 200:
            return False, f"Verification endpoint returned HTTP {status_code}."

        ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ctype and ctype != "text/plain":
            return False, "Verification file must be served as text/plain."

        try:
            text_body = body.decode("utf-8").strip()
        except UnicodeDecodeError:
            return False, "Verification file must be valid UTF-8 text."

        if hmac.compare_digest(text_body, expected_token):
            return True, "HTTP .well-known ownership challenge verified."
        return False, "Verification file content did not match expected token."

    return False, "Maximum redirect limit exceeded."
