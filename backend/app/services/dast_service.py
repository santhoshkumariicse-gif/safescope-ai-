import logging
import time
from typing import Any, Dict, List
import httpx
from app.core.config import get_settings
from app.utils.normalizers import (
    compute_fingerprint,
    extract_endpoint_path,
    normalize_category,
    normalize_severity,
)
from app.utils.url_validator import validate_target_url

logger = logging.getLogger(__name__)

RISK_MAP = {
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "info",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
}

CONFIDENCE_MAP = {
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "false_positive",
}


def normalize_zap_alerts(alerts: List[Dict[str, Any]], website_id: int | None, scan_job_id: int | None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for alert in alerts:
        plugin_id = str(alert.get("pluginId") or alert.get("id") or "zap-unknown")
        rule_id = f"zap-{plugin_id}"
        name = alert.get("name") or alert.get("alert") or rule_id
        desc = alert.get("description") or ""
        cwe_id = f"CWE-{alert['cweid']}" if alert.get("cweid") and str(alert.get("cweid")) != "-1" else None
        url = alert.get("url") or ""
        param = alert.get("param") or None
        method = alert.get("method") or None
        evidence = (alert.get("evidence") or "")[:1500] or None
        risk = str(alert.get("riskcode") or alert.get("risk") or "0").lower()
        sev = normalize_severity(RISK_MAP.get(risk, risk))
        conf_code = str(alert.get("confidence") or "2").lower()
        category = normalize_category(f"{name} {desc} {cwe_id or ''}")
        fingerprint = compute_fingerprint("owasp_zap", rule_id, endpoint=url, parameter=param)

        findings.append(
            {
                "fingerprint": fingerprint,
                "scan_job_id": scan_job_id,
                "website_id": website_id,
                "source": "owasp_zap",
                "rule_id": rule_id,
                "category": category,
                "title": name[:290],
                "description": desc[:2000],
                "severity": sev,
                "scanner_confidence": CONFIDENCE_MAP.get(conf_code, conf_code),
                "verification_status": "unverified",
                "lifecycle_status": "open",
                "endpoint": extract_endpoint_path(url) or url,
                "http_method": method,
                "parameter": param,
                "evidence": evidence,
                "cwe_id": cwe_id,
                "raw_payload": alert,
            }
        )
    return findings


def run_zap_scan(
    target_url: str,
    mode: str,
    website_id: int | None,
    scan_job_id: int | None,
    ownership_verified: bool,
    active_scan_approved: bool,
) -> List[Dict[str, Any]]:
    """
    Run a controlled OWASP ZAP scan via its REST API with strict SSRF,
    ownership verification, and active-scan approval gates.
    """
    settings = get_settings()
    if not ownership_verified:
        raise PermissionError("Website ownership must be verified before DAST scanning.")

    ok, reason = validate_target_url(
        target_url,
        allow_local_testing_targets=settings.ZAP_ALLOW_LOCAL_TESTING_TARGETS,
    )
    if not ok:
        raise PermissionError(f"Target URL rejected by SSRF guard: {reason}")

    if mode == "active" and (not settings.ZAP_ALLOW_ACTIVE_SCAN or not active_scan_approved):
        raise PermissionError(
            "Active DAST scanning requires both server flag ZAP_ALLOW_ACTIVE_SCAN=true and per-site approval."
        )

    if not settings.ZAP_ENABLED:
        raise RuntimeError(
            "OWASP ZAP integration is disabled (ZAP_ENABLED=false). Start ZAP via Docker security profile and enable ZAP_ENABLED=true."
        )

    base = settings.ZAP_API_URL.rstrip("/")
    params_auth = {"apikey": settings.ZAP_API_KEY} if settings.ZAP_API_KEY else {}

    with httpx.Client(timeout=90.0, follow_redirects=False) as client:
        # 1. Seed normal target root (+ optional benign Juice Shop SPA API routes) so spider sees SPA endpoints
        try:
            client.get(
                f"{base}/JSON/core/action/accessUrl/",
                params={**params_auth, "url": target_url, "followRedirects": "false"},
            )
            if "juice-shop" in target_url:
                for api_path in ("/rest/products/search?q=apple", "/rest/user/login", "/rest/user/whoami"):
                    client.get(
                        f"{base}/JSON/core/action/accessUrl/",
                        params={**params_auth, "url": f"{target_url.rstrip('/')}{api_path}", "followRedirects": "false"},
                    )
        except Exception:
            logger.debug("Optional ZAP URL seeding skipped")

        # 2. Trigger spider crawl (controlled rate)
        spider_res = client.get(
            f"{base}/JSON/spider/action/scan/",
            params={**params_auth, "url": target_url, "maxChildren": "20", "recurse": "true"},
        )
        spider_res.raise_for_status()
        scan_id = spider_res.json().get("scan", "0")

        for _ in range(30):
            status_res = client.get(
                f"{base}/JSON/spider/view/status/",
                params={**params_auth, "scanId": scan_id},
            )
            status_res.raise_for_status()
            if int(status_res.json().get("status", 0)) >= 100:
                break
            time.sleep(2)

        # 3. Optional active scan (only if explicitly approved; rate-limited)
        if mode == "active":
            delay_ms = int(1000 / max(1, settings.ZAP_MAX_REQUESTS_PER_SECOND))
            client.get(
                f"{base}/JSON/ascan/action/setOptionDelayInMs/",
                params={**params_auth, "Integer": str(delay_ms)},
            )
            ascan_res = client.get(
                f"{base}/JSON/ascan/action/scan/",
                params={**params_auth, "url": target_url, "recurse": "true"},
            )
            ascan_res.raise_for_status()
            ascan_id = ascan_res.json().get("scan", "0")
            for _ in range(120):
                st = client.get(
                    f"{base}/JSON/ascan/view/status/",
                    params={**params_auth, "scanId": ascan_id},
                )
                st.raise_for_status()
                if int(st.json().get("status", 0)) >= 100:
                    break
                time.sleep(3)

        # 4. Collect alerts (up to 1000 so active findings are not truncated behind passive headers)
        alerts_res = client.get(
            f"{base}/JSON/core/view/alerts/",
            params={**params_auth, "baseurl": target_url, "start": "0", "count": "1000"},
        )
        alerts_res.raise_for_status()
        alerts = alerts_res.json().get("alerts") or []
        return normalize_zap_alerts(alerts, website_id=website_id, scan_job_id=scan_job_id)
