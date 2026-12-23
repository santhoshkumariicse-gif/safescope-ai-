import hashlib
import hmac
from typing import Any, Dict, List


def verify_github_signature(raw_body: bytes, signature_header: str | None, secret: str) -> bool:
    """
    Validate GitHub webhook HMAC-SHA256 signature (`X-Hub-Signature-256`)
    using constant-time comparison to prevent timing attacks.
    """
    if not secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def extract_github_event_details(event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract repository name, branch, commit SHA, and changed files
    from GitHub `push` or `pull_request` webhook payloads.
    """
    repo_info = payload.get("repository") or {}
    repo_full_name = repo_info.get("full_name") or repo_info.get("name") or "unknown"
    changed_files: List[str] = []
    branch = None
    commit_sha = None

    if event_type == "push":
        ref = payload.get("ref") or ""
        branch = ref.replace("refs/heads/", "") if ref.startswith("refs/heads/") else ref
        commit_sha = payload.get("after")
        for commit in payload.get("commits") or []:
            for field in ("added", "modified", "removed"):
                changed_files.extend(commit.get(field) or [])
    elif event_type == "pull_request":
        pr = payload.get("pull_request") or {}
        head = pr.get("head") or {}
        branch = head.get("ref")
        commit_sha = head.get("sha")
        # GitHub PR webhook payloads don't include full file lists; callers can fetch via API with least-privilege PAT.
        action = payload.get("action", "")
        if action:
            changed_files = []

    # Deduplicate while preserving order
    unique_files = list(dict.fromkeys(changed_files))
    return {
        "repository_full_name": repo_full_name,
        "branch": branch,
        "commit_sha": commit_sha,
        "changed_files": unique_files,
    }
