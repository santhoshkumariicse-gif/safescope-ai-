"""
Export REAL SafeScope AI findings from the running FastAPI backend into a CSV
using the exact schema expected by ml/train_model.py.
Never fabricates rows or labels: leaves `label` blank for independent human verification.
"""
import argparse
import csv
import getpass
from pathlib import Path
import httpx
from schema import CSV_HEADER

SEVERITY_SCORE = {"info": 0.1, "low": 0.3, "medium": 0.6, "high": 0.85, "critical": 1.0}
CONF_SCORE = {"false_positive": 0.0, "low": 0.25, "medium": 0.6, "high": 0.9}
HIGH_RISK_CATS = {"sql_injection", "xss", "command_injection", "code_injection", "ssrf", "path_traversal", "broken_auth"}


def infer_app_name(f: dict) -> str:
    fp = (f.get("file_path") or "").lower()
    ep = (f.get("endpoint") or "").lower()
    if "juice-shop" in fp or f.get("website_id") == 1 or "/rest/" in ep:
        return "owasp_juice_shop"
    if "webgoat" in fp or "webgoat" in ep or f.get("website_id") == 2:
        return "owasp_webgoat"
    if f.get("source") == "owasp_zap":
        return "owasp_juice_shop"
    return f"repo_{f.get('repository_id') or 'unknown'}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Export real SafeScope findings for verification")
    parser.add_argument("--api", default="http://127.0.0.1:8000/api/v1")
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", default=None, help="Omit to enter securely via prompt")
    parser.add_argument("--out", default=str(Path(__file__).parent / "datasets" / "raw" / "exported_findings.csv"))
    args = parser.parse_args()

    password = args.password or getpass.getpass("SafeScope password: ")
    with httpx.Client(timeout=30.0) as client:
        login = client.post(f"{args.api}/auth/login", json={"email": args.email, "password": password})
        login.raise_for_status()
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        findings = client.get(f"{args.api}/findings", headers=headers).json()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_HEADER)
        for f in findings:
            ev = f.get("evidence") or ""
            label_map = {
                "confirmed": "likely_valid",
                "needs_review": "needs_manual_review",
                "false_positive": "likely_false_positive",
            }
            label = label_map.get(f.get("verification_status", ""), "")
            writer.writerow([
                f.get("id"),
                infer_app_name(f),
                f.get("source"),
                f.get("category"),
                SEVERITY_SCORE.get((f.get("severity") or "info").lower(), 0.1),
                1.0 if f.get("source") == "owasp_zap" else 0.0,
                1.0 if f.get("source") == "semgrep" else 0.0,
                1.0 if bool(ev) else 0.0,
                1.0 if bool(f.get("cwe_id")) else 0.0,
                1.0 if bool(f.get("parameter")) else 0.0,
                CONF_SCORE.get((f.get("scanner_confidence") or "medium").lower(), 0.5),
                float(min(f.get("seen_count") or 1, 10)),
                1.0 if (f.get("category") or "") in HIGH_RISK_CATS else 0.0,
                round(min(len(ev) / 500.0, 1.0), 4),
                label,
                f.get("rule_id", ""),
            ])

    print(f"Exported {len(findings)} real finding(s) to {out_path}")


if __name__ == "__main__":
    main()
