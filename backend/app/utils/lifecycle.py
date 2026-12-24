from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.models.models import Finding, FindingHistory


def upsert_finding(db: Session, data: dict) -> tuple[Finding, str]:
    """
    Create a new finding or update an existing one by (organization_id, fingerprint),
    tracking lifecycle transitions: open -> fixed -> reopened or recurring.
    """
    q = db.query(Finding).filter(Finding.fingerprint == data["fingerprint"])
    if data.get("organization_id") is not None:
        q = q.filter(Finding.organization_id == data["organization_id"])
    existing = q.first()
    now = datetime.now(timezone.utc)

    if not existing:
        finding = Finding(**data, first_seen_at=now, last_seen_at=now, seen_count=1)
        db.add(finding)
        db.flush()
        db.add(
            FindingHistory(
                finding_id=finding.id,
                event_type="created",
                new_value="open",
                notes=f"Initial detection by {finding.source} ({finding.rule_id}).",
            )
        )
        return finding, "created"

    existing.last_seen_at = now
    existing.seen_count += 1
    existing.scan_job_id = data.get("scan_job_id", existing.scan_job_id)
    if data.get("commit_sha"):
        existing.commit_sha = data["commit_sha"]
    existing.evidence = data.get("evidence") or existing.evidence
    if data.get("category") and data["category"] != "other":
        existing.category = data["category"]

    if existing.lifecycle_status == "fixed":
        existing.lifecycle_status = "reopened"
        db.add(
            FindingHistory(
                finding_id=existing.id,
                event_type="reopened",
                old_value="fixed",
                new_value="reopened",
                notes="Previously fixed finding reappeared in a later scan.",
            )
        )
        return existing, "reopened"

    if existing.lifecycle_status in {"open", "reopened", "recurring"}:
        old = existing.lifecycle_status
        existing.lifecycle_status = "recurring"
        db.add(
            FindingHistory(
                finding_id=existing.id,
                event_type="recurring",
                old_value=old,
                new_value="recurring",
                notes=f"Seen again (total count: {existing.seen_count}).",
            )
        )
    return existing, "recurring"
