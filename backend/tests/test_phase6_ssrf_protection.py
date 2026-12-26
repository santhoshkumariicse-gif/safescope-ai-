"""Phase 6B SSRF & DNS-rebinding protection tests for HTTP .well-known ownership verification."""
import socket
import ssl
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services.ownership_verifier import (  # noqa: E402
    normalize_and_validate_origin,
    resolve_and_validate_public_ips,
    verify_http_well_known_challenge,
)


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://example.com",
        "gopher://127.0.0.1:6379/_INFO",
        "http://user:pass@example.com",
        "https://example.com:8443",
        "http://example.com:8080",
        "https://example.com/#frag",
        "http://127.0.0.1",
        "http://[::1]",
        "http://169.254.169.254",
        "http://localhost",
        "http://postgres.internal",
        "http://printer.local",
        "http://metadata.google.internal",
    ],
)
def test_normalize_rejects_unsafe_origins(bad_url):
    with pytest.raises(ValueError):
        normalize_and_validate_origin(bad_url)


@pytest.mark.parametrize(
    "bad_ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.10",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_dns_resolution_blocks_prohibited_ips(bad_ip):
    fake_info = [(socket.AF_INET6 if ":" in bad_ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (bad_ip, 443))]
    with patch("app.services.ownership_verifier.socket.getaddrinfo", return_value=fake_info):
        with pytest.raises(ValueError):
            resolve_and_validate_public_ips("target.example.com", 443)


def test_well_known_valid_wrong_http_error_content_type_and_self_api():
    token = "ssv_well_known_secret_token_999"
    with patch("app.services.ownership_verifier.resolve_and_validate_public_ips", return_value=["93.184.216.34"]):
        # Valid exact response
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            return_value=(200, {"content-type": "text/plain; charset=utf-8"}, f"{token}\n".encode("utf-8")),
        ) as mock_get:
            ok, _ = verify_http_well_known_challenge("https://app.example.com", token)
            assert ok is True
            # Confirm pinned IP was passed explicitly
            assert mock_get.call_args.args[3] == "93.184.216.34"

        # Wrong content
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            return_value=(200, {"content-type": "text/plain"}, b"wrong-token"),
        ):
            ok, _ = verify_http_well_known_challenge("https://app.example.com", token)
            assert ok is False

        # HTTP 404
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            return_value=(404, {"content-type": "text/plain"}, b"not found"),
        ):
            ok, msg = verify_http_well_known_challenge("https://app.example.com", token)
            assert ok is False and "404" in msg

        # Wrong content type (HTML)
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            return_value=(200, {"content-type": "text/html"}, token.encode("utf-8")),
        ):
            ok, msg = verify_http_well_known_challenge("https://app.example.com", token)
            assert ok is False and "text/plain" in msg

        # SafeScope self-API response rejected
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            return_value=(200, {"content-type": "application/json", "x-request-id": "abc"}, b"{}"),
        ):
            ok, msg = verify_http_well_known_challenge("https://app.example.com", token)
            assert ok is False and "Self-hosted" in msg

        # TLS verification error rejected
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            side_effect=ssl.SSLCertVerificationError("self-signed"),
        ):
            ok, msg = verify_http_well_known_challenge("https://app.example.com", token)
            assert ok is False and "TLS" in msg

        # Timeout rejected
        with patch("app.services.ownership_verifier._pinned_http_get", side_effect=socket.timeout("timed out")):
            ok, msg = verify_http_well_known_challenge("https://app.example.com", token)
            assert ok is False and "timed out" in msg

        # Oversized body (>4096B) rejected
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            side_effect=ValueError("Verification response exceeded maximum allowed size."),
        ):
            ok, msg = verify_http_well_known_challenge("https://app.example.com", token)
            assert ok is False and "size" in msg


def test_well_known_redirect_rejection_loop_and_per_hop_ssrf():
    token = "ssv_redir_token_123456"
    with patch("app.services.ownership_verifier.resolve_and_validate_public_ips", return_value=["93.184.216.34"]):
        # Default rejects redirects outright
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            return_value=(302, {"location": "https://other.example.com/.well-known/safescope-verification"}, b""),
        ):
            ok, msg = verify_http_well_known_challenge("https://app.example.com", token, allow_redirects=False)
            assert ok is False and "redirect" in msg.lower()

        # Redirect to localhost rejected even when allow_redirects=True
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            return_value=(302, {"location": "http://127.0.0.1/.well-known/safescope-verification"}, b""),
        ):
            ok, _ = verify_http_well_known_challenge("https://app.example.com", token, allow_redirects=True)
            assert ok is False

        # Redirect loop rejected
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            return_value=(302, {"location": "https://app.example.com/.well-known/safescope-verification"}, b""),
        ):
            ok, msg = verify_http_well_known_challenge("https://app.example.com", token, allow_redirects=True)
            assert ok is False and "loop" in msg.lower()

    # Redirect to hostname resolving to private IP rejected on second hop
    def _dns_side_effect(host, port):
        if host == "evil-internal.example.com":
            raise ValueError("Private IP destination is prohibited.")
        return ["93.184.216.34"]

    with patch("app.services.ownership_verifier.resolve_and_validate_public_ips", side_effect=_dns_side_effect):
        with patch(
            "app.services.ownership_verifier._pinned_http_get",
            return_value=(302, {"location": "https://evil-internal.example.com/.well-known/safescope-verification"}, b""),
        ):
            ok, msg = verify_http_well_known_challenge("https://app.example.com", token, allow_redirects=True)
            assert ok is False and "Private" in msg


def test_dns_rebinding_defeated_by_ip_pinning():
    """Second DNS lookup returning 127.0.0.1 MUST NOT affect the already-pinned socket connect."""
    token = "ssv_rebind_token_12345"
    dns_calls = {"n": 0}

    def _flipping_getaddrinfo(host, port, **kwargs):
        dns_calls["n"] += 1
        ip = "93.184.216.34" if dns_calls["n"] == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    pinned_seen = []

    def _capture_connect(scheme, host, port, pinned_ip, path, **kwargs):
        pinned_seen.append(pinned_ip)
        return (200, {"content-type": "text/plain"}, token.encode("utf-8"))

    with patch("app.services.ownership_verifier.socket.getaddrinfo", side_effect=_flipping_getaddrinfo):
        with patch("app.services.ownership_verifier._pinned_http_get", side_effect=_capture_connect):
            ok, _ = verify_http_well_known_challenge("https://rebind-test.example.com", token)
    assert ok is True
    assert pinned_seen == ["93.184.216.34"]
    assert dns_calls["n"] == 1  # single resolution passed straight to pinned socket
