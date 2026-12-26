import os
import sys
import tempfile
from pathlib import Path
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.core.rls import clear_rls_context, set_rls_bypass, set_tenant_context  # noqa: E402
from app.models.models import Finding, Organization  # noqa: E402
from app.services.celery_app import _validate_org_id, run_dast_job_task, run_sast_job_task  # noqa: E402


def test_alembic_clean_install_upgrade_and_downgrade(tmp_path):
    db_file = tmp_path / "clean_alembic.db"
    db_url = f"sqlite:///{db_file}"
    prev_mig = os.environ.get("MIGRATION_DATABASE_URL")
    os.environ["MIGRATION_DATABASE_URL"] = db_url
    try:
        cfg = Config(str(BACKEND_DIR / "alembic.ini"))
        command.upgrade(cfg, "head")

        eng = create_engine(db_url)
        tables = set(inspect(eng).get_table_names())
        expected = {
            "alembic_version",
            "organizations",
            "users",
            "repositories",
            "websites",
            "github_events",
            "scan_jobs",
            "findings",
            "finding_history",
            "correlated_findings",
            "reports",
            "audit_logs",
            "refresh_tokens",
            "organization_invites",
        }
        assert expected.issubset(tables)

        # Re-running upgrade head is a safe no-op
        command.upgrade(cfg, "head")

        # Verify UNIQUE (organization_id, fingerprint) enforced on clean schema
        from sqlalchemy.orm import sessionmaker
        Sess = sessionmaker(bind=eng)
        db = Sess()
        try:
            org = Organization(name="Test Org", slug="test-org")
            db.add(org)
            db.flush()
            f1 = Finding(
                organization_id=org.id,
                fingerprint="dup-fp-001",
                source="semgrep",
                rule_id="r1",
                category="xss",
                title="T1",
                severity="high",
            )
            f2 = Finding(
                organization_id=org.id,
                fingerprint="dup-fp-001",
                source="semgrep",
                rule_id="r1",
                category="xss",
                title="T2",
                severity="high",
            )
            db.add(f1)
            db.commit()
            db.add(f2)
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
        finally:
            db.close()

        # Verify downgrade works cleanly in isolated test DB
        command.downgrade(cfg, "base")
        remaining = set(inspect(eng).get_table_names()) - {"alembic_version"}
        assert remaining == set()
        eng.dispose()
    finally:
        if prev_mig is None:
            os.environ.pop("MIGRATION_DATABASE_URL", None)
        else:
            os.environ["MIGRATION_DATABASE_URL"] = prev_mig


def test_rls_session_helpers_and_celery_org_validation(tmp_path):
    from sqlalchemy.orm import sessionmaker

    eng = create_engine(f"sqlite:///{tmp_path}/rls_ctx.db")
    db = sessionmaker(bind=eng)()
    try:
        with pytest.raises(ValueError):
            set_tenant_context(db, 0)
        with pytest.raises(ValueError):
            set_tenant_context(db, -5)
        with pytest.raises(ValueError):
            set_tenant_context(db, True)
        with pytest.raises(ValueError):
            set_rls_bypass(db, "   ")

        set_tenant_context(db, 42)
        assert db.info["rls_org_id"] == 42 and db.info["rls_bypass"] is False

        set_rls_bypass(db, "unit_test_auth")
        assert db.info["rls_org_id"] is None and db.info["rls_bypass"] is True

        clear_rls_context(db)
        assert db.info["rls_org_id"] is None and db.info["rls_bypass"] is False
    finally:
        db.close()
        eng.dispose()

    # Celery explicit organization_id validation (fail closed)
    assert _validate_org_id(7) == 7
    for bad in (None, 0, -1, True):
        with pytest.raises(ValueError):
            _validate_org_id(bad)
    with pytest.raises(ValueError):
        run_sast_job_task.run(1, None)
    with pytest.raises(ValueError):
        run_dast_job_task.run(1, "passive", None)
