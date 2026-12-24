import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List
from app.core.config import get_settings
from app.utils.normalizers import (
    compute_fingerprint,
    normalize_category,
    normalize_severity,
)

logger = logging.getLogger(__name__)


def resolve_safe_repo_path(local_path: str) -> Path:
    """
    Restrict SAST scans to directories inside SEMGREP_ALLOWED_BASE_DIR
    to prevent arbitrary filesystem scanning / path traversal.
    """
    settings = get_settings()
    base_dir = Path(settings.SEMGREP_ALLOWED_BASE_DIR).resolve()
    candidate = Path(local_path)
    if not candidate.is_absolute():
        resolved = (Path.cwd() / candidate).resolve()
    else:
        resolved = candidate.resolve()

    try:
        resolved.relative_to(base_dir)
    except ValueError:
        raise ValueError(
            f"Repository path '{local_path}' must reside inside allowed workspace directory '{base_dir}'."
        )
    if not resolved.exists() or not resolved.is_dir():
        raise ValueError(f"Repository path '{local_path}' does not exist or is not a directory.")
    return resolved


def normalize_semgrep_output(raw_json: Dict[str, Any], repository_id: int | None, scan_job_id: int | None) -> List[Dict[str, Any]]:
    """
    Normalize Semgrep JSON output into SafeScope AI Finding dictionaries.
    Does NOT mark alerts as confirmed vulnerabilities.
    """
    findings: List[Dict[str, Any]] = []
    for item in raw_json.get("results") or []:
        rule_id = item.get("check_id") or "semgrep.unknown"
        extra = item.get("extra") or {}
        message = extra.get("message") or f"Semgrep rule matched: {rule_id}"
        metadata = extra.get("metadata") or {}
        cwe_raw = metadata.get("cwe")
        if isinstance(cwe_raw, list):
            cwe_str = str(cwe_raw[0]) if cwe_raw else None
        else:
            cwe_str = str(cwe_raw) if cwe_raw else None
        if cwe_str:
            m = re.search(r"CWE-\d+", cwe_str, re.I)
            cwe_id = m.group(0).upper() if m else cwe_str[:40]
        else:
            cwe_id = None

        file_path = item.get("path")
        start = item.get("start") or {}
        end = item.get("end") or {}
        line_number = start.get("line")
        snippet = (extra.get("lines") or "").strip()[:1500]
        if snippet.lower() == "requires login" and file_path and line_number:
            # Read actual snippet locally only if path resides strictly inside SEMGREP_ALLOWED_BASE_DIR
            try:
                base_dir = Path(get_settings().SEMGREP_ALLOWED_BASE_DIR).resolve()
                p = Path(file_path).resolve()
                p.relative_to(base_dir)
                if p.exists() and p.is_file():
                    file_lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
                    s_idx = max(0, int(line_number) - 1)
                    e_idx = min(len(file_lines), int(end.get("line") or line_number))
                    snippet = "\n".join(file_lines[s_idx:e_idx]).strip()[:1500]
            except (OSError, ValueError):
                snippet = ""
        if snippet.lower() == "requires login":
            snippet = ""
        raw_sev = extra.get("severity")
        category = normalize_category(f"{rule_id} {message} {cwe_id or ''}")
        fingerprint = compute_fingerprint("semgrep", rule_id, file_path=file_path, line_number=line_number)

        findings.append(
            {
                "fingerprint": fingerprint,
                "scan_job_id": scan_job_id,
                "repository_id": repository_id,
                "source": "semgrep",
                "rule_id": rule_id,
                "category": category,
                "title": message[:290],
                "description": message,
                "severity": normalize_severity(raw_sev),
                "scanner_confidence": str(metadata.get("confidence", "medium")).lower(),
                "verification_status": "unverified",
                "lifecycle_status": "open",
                "file_path": file_path,
                "line_number": int(line_number) if line_number else None,
                "evidence": snippet or None,
                "cwe_id": cwe_id,
                "raw_payload": item,
            }
        )
    return findings


import tempfile
from urllib.parse import urlparse


def clone_repo_temporarily(github_url: str, branch: str | None = None, commit_sha: str | None = None) -> Path:
    """
    Safely clone an authorized remote Git repository into a temporary directory
    inside SEMGREP_ALLOWED_BASE_DIR without exposing application secrets.
    Caller must delete the returned directory after scanning.
    """
    settings = get_settings()
    parsed = urlparse(github_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only http/https repository URLs may be cloned.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in clone URLs are forbidden.")
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("Git binary is not installed in this runtime environment.")

    base_dir = Path(settings.SEMGREP_ALLOWED_BASE_DIR).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix="gh_clone_", dir=str(base_dir)))
    safe_env = {
        k: v
        for k, v in os.environ.items()
        if k in {"PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "SYSTEMROOT"}
    }
    safe_env["GIT_TERMINAL_PROMPT"] = "0"
    clone_url = github_url.strip()
    clone_cmd = [git_bin, "clone", "--depth", "1"]
    if branch:
        clone_cmd.extend(["--branch", branch])
    clone_cmd.extend([clone_url, str(temp_dir)])
    try:
        res = subprocess.run(
            clone_cmd,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
            env=safe_env,
        )
        if res.returncode != 0:
            raise RuntimeError(f"git clone failed (exit {res.returncode}): {res.stderr.strip()[:400]}")
        if commit_sha and re.fullmatch(r"[0-9a-fA-F]{7,40}", commit_sha):
            chk = subprocess.run(
                [git_bin, "-C", str(temp_dir), "checkout", "--detach", commit_sha],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
                env=safe_env,
            )
            if chk.returncode != 0:
                logger.warning("Could not detach HEAD to %s; scanning default branch head.", commit_sha)
        return temp_dir
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def run_semgrep_scan(local_path: str, repository_id: int | None, scan_job_id: int | None) -> List[Dict[str, Any]]:
    """
    Execute Semgrep Community Edition in an isolated subprocess without shell=True.
    Raises RuntimeError clearly if Semgrep is not installed or times out.
    """
    settings = get_settings()
    if not settings.SEMGREP_ENABLED:
        raise RuntimeError("Semgrep scanning is disabled via SEMGREP_ENABLED=false.")

    safe_dir = resolve_safe_repo_path(local_path)
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        raise RuntimeError(
            "Semgrep CLI is not installed or not on PATH. Install via 'pip install semgrep' (Linux/WSL/Docker recommended on Windows)."
        )

    cmd = [
        semgrep_bin,
        "--config",
        "p/owasp-top-ten",
        "--json",
        "--quiet",
        "--no-git-ignore",
        str(safe_dir),
    ]
    logger.info("Running Semgrep SAST scan in %s", safe_dir)
    # Minimal environment prevents leaking SECRET_KEY, DB creds, GitHub/ZAP tokens to scanner subprocess
    safe_env = {
        k: v
        for k, v in os.environ.items()
        if k in {"PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "SYSTEMROOT"}
    }
    safe_env["SEMGREP_SEND_METRICS"] = "off"

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=settings.SEMGREP_TIMEOUT_SECONDS,
            check=False,
            env=safe_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Semgrep scan timed out after {settings.SEMGREP_TIMEOUT_SECONDS}s.") from exc
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Semgrep exited with code {result.returncode}: {result.stderr.strip()[:500]}")

    try:
        raw_json = json.loads(result.stdout or '{"results": []}')
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Semgrep returned invalid JSON output: {exc}") from exc
    return normalize_semgrep_output(raw_json, repository_id=repository_id, scan_job_id=scan_job_id)
