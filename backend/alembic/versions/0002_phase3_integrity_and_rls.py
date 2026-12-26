"""Phase 3 enterprise DB integrity, constraints, indexes, RLS, and runtime role.

Revision ID: 0002_phase3_integrity_and_rls
Revises: 0001_batch1_baseline
Create Date: 2026-12-26
"""
import os
import re
from typing import Sequence, Union
from alembic import op
from sqlalchemy import inspect, text

revision: str = "0002_phase3_integrity_and_rls"
down_revision: Union[str, None] = "0001_batch1_baseline"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Tenant-owned tables receiving organization_id FK + FORCE ROW LEVEL SECURITY
TENANT_TABLES = [
    "users",
    "repositories",
    "websites",
    "github_events",
    "scan_jobs",
    "findings",
    "correlated_findings",
    "reports",
    "audit_logs",
    "refresh_tokens",
    "organization_invites",
]

# Tables where organization_id MUST be NOT NULL (github_events allows NULL for unlinked pings)
NOT_NULL_ORG_TABLES = [
    "users",
    "repositories",
    "websites",
    "scan_jobs",
    "findings",
    "correlated_findings",
    "reports",
    "audit_logs",
    "refresh_tokens",
    "organization_invites",
]

ORG_POLICY_EXPR = (
    "(current_setting('app.rls_bypass', true) = 'on' "
    "OR organization_id = NULLIF(current_setting('app.current_org_id', true), '')::integer)"
)

FINDING_HISTORY_POLICY_EXPR = (
    "(current_setting('app.rls_bypass', true) = 'on' "
    "OR EXISTS (SELECT 1 FROM findings f "
    "WHERE f.id = finding_history.finding_id "
    "AND f.organization_id = NULLIF(current_setting('app.current_org_id', true), '')::integer))"
)


def _has_fk(insp, table: str, col: str, ref_table: str) -> bool:
    for fk in insp.get_foreign_keys(table):
        if fk.get("constrained_columns") == [col] and fk.get("referred_table") == ref_table:
            return True
    return False


def _has_unique(insp, table: str, cols: list[str]) -> bool:
    target = sorted(cols)
    for uq in insp.get_unique_constraints(table):
        if sorted(uq.get("column_names") or []) == target:
            return True
    for ix in insp.get_indexes(table):
        if ix.get("unique") and sorted(ix.get("column_names") or []) == target:
            return True
    return False


def _has_index(insp, table: str, name: str) -> bool:
    return any(ix.get("name") == name for ix in insp.get_indexes(table))


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    if is_pg:
        bind.execute(text("SELECT pg_advisory_xact_lock(748392011)"))

    insp = inspect(bind)

    # 1. Fail fast if existing data violates integrity invariants (never delete records!)
    for t in NOT_NULL_ORG_TABLES:
        nulls = bind.execute(text(f"SELECT count(*) FROM {t} WHERE organization_id IS NULL")).scalar()
        if nulls:
            raise RuntimeError(f"Integrity pre-check failed: {t} has {nulls} NULL organization_id row(s).")

    dups = bind.execute(
        text(
            "SELECT organization_id, fingerprint, count(*) "
            "FROM findings GROUP BY organization_id, fingerprint HAVING count(*) > 1"
        )
    ).fetchall()
    if dups:
        raise RuntimeError(f"Integrity pre-check failed: {len(dups)} duplicate (organization_id, fingerprint) group(s).")

    # 2. Foreign keys & NOT NULL (PostgreSQL native DDL; SQLite uses batch/model metadata on clean installs)
    if is_pg:
        for t in TENANT_TABLES:
            if not _has_fk(insp, t, "organization_id", "organizations"):
                ondelete = "CASCADE" if t == "organization_invites" else "SET NULL"
                if t in NOT_NULL_ORG_TABLES and t != "organization_invites":
                    ondelete = "RESTRICT"
                bind.execute(
                    text(
                        f"ALTER TABLE {t} ADD CONSTRAINT fk_{t}_organization_id "
                        f"FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE {ondelete}"
                    )
                )
        if not _has_fk(insp, "scan_jobs", "github_event_id", "github_events"):
            bind.execute(
                text(
                    "ALTER TABLE scan_jobs ADD CONSTRAINT fk_scan_jobs_github_event_id "
                    "FOREIGN KEY (github_event_id) REFERENCES github_events(id) ON DELETE SET NULL"
                )
            )
        for t in NOT_NULL_ORG_TABLES:
            bind.execute(text(f"ALTER TABLE {t} ALTER COLUMN organization_id SET NOT NULL"))

        # 3. Composite uniqueness: UNIQUE(organization_id, fingerprint) on findings
        if not _has_unique(insp, "findings", ["organization_id", "fingerprint"]):
            bind.execute(
                text(
                    "ALTER TABLE findings ADD CONSTRAINT uq_findings_org_fingerprint "
                    "UNIQUE (organization_id, fingerprint)"
                )
            )

        # 4. Performance & tenant-isolation composite indexes
        idx_defs = [
            ("findings", "ix_findings_org_created", "(organization_id, created_at DESC)"),
            ("findings", "ix_findings_org_severity", "(organization_id, severity)"),
            ("scan_jobs", "ix_scan_jobs_org_status", "(organization_id, status)"),
            ("audit_logs", "ix_audit_logs_org_created", "(organization_id, created_at DESC)"),
            ("correlated_findings", "ix_correlated_org_score", "(organization_id, correlation_score DESC)"),
        ]
        for tbl, idx_name, cols_sql in idx_defs:
            if not _has_index(insp, tbl, idx_name):
                bind.execute(text(f"CREATE INDEX {idx_name} ON {tbl} {cols_sql}"))

        # 5. PostgreSQL Row-Level Security (ENABLE + FORCE) with fail-closed policies
        for t in TENANT_TABLES:
            bind.execute(text(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY"))
            bind.execute(text(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY"))
            for action in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                pol = f"rls_{t}_{action.lower()}"
                bind.execute(text(f"DROP POLICY IF EXISTS {pol} ON {t}"))
                if action == "SELECT":
                    bind.execute(text(f"CREATE POLICY {pol} ON {t} FOR SELECT USING {ORG_POLICY_EXPR}"))
                elif action == "INSERT":
                    bind.execute(text(f"CREATE POLICY {pol} ON {t} FOR INSERT WITH CHECK {ORG_POLICY_EXPR}"))
                elif action == "UPDATE":
                    bind.execute(
                        text(
                            f"CREATE POLICY {pol} ON {t} FOR UPDATE "
                            f"USING {ORG_POLICY_EXPR} WITH CHECK {ORG_POLICY_EXPR}"
                        )
                    )
                else:
                    bind.execute(text(f"CREATE POLICY {pol} ON {t} FOR DELETE USING {ORG_POLICY_EXPR}"))

        # finding_history inherits tenant isolation via parent findings FK
        bind.execute(text("ALTER TABLE finding_history ENABLE ROW LEVEL SECURITY"))
        bind.execute(text("ALTER TABLE finding_history FORCE ROW LEVEL SECURITY"))
        for action in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            pol = f"rls_finding_history_{action.lower()}"
            bind.execute(text(f"DROP POLICY IF EXISTS {pol} ON finding_history"))
            if action == "SELECT":
                bind.execute(text(f"CREATE POLICY {pol} ON finding_history FOR SELECT USING {FINDING_HISTORY_POLICY_EXPR}"))
            elif action == "INSERT":
                bind.execute(text(f"CREATE POLICY {pol} ON finding_history FOR INSERT WITH CHECK {FINDING_HISTORY_POLICY_EXPR}"))
            elif action == "UPDATE":
                bind.execute(
                    text(
                        f"CREATE POLICY {pol} ON finding_history FOR UPDATE "
                        f"USING {FINDING_HISTORY_POLICY_EXPR} WITH CHECK {FINDING_HISTORY_POLICY_EXPR}"
                    )
                )
            else:
                bind.execute(text(f"CREATE POLICY {pol} ON finding_history FOR DELETE USING {FINDING_HISTORY_POLICY_EXPR}"))

        # 6. Provision least-privilege non-superuser, NOBYPASSRLS runtime role `safescope_app`
        role_name = os.environ.get("APP_DB_ROLE", "safescope_app")
        if not re.fullmatch(r"[a-z_][a-z0-9_]{2,40}", role_name):
            raise RuntimeError("Invalid APP_DB_ROLE identifier.")
        exists = bind.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role_name}).scalar()
        if not exists:
            bind.execute(
                text(
                    f"CREATE ROLE {role_name} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT"
                )
            )
        else:
            bind.execute(
                text(f"ALTER ROLE {role_name} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS")
            )
        db_name = bind.execute(text("SELECT current_database()")).scalar()
        bind.execute(text(f'GRANT CONNECT ON DATABASE "{db_name}" TO {role_name}'))
        bind.execute(text(f"GRANT USAGE ON SCHEMA public TO {role_name}"))
        bind.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role_name}"))
        bind.execute(text(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role_name}"))
        bind.execute(text(f"REVOKE ALL ON TABLE alembic_version FROM {role_name}"))
        bind.execute(
            text(
                f"ALTER DEFAULT PRIVILEGES IN SCHEMA public "
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role_name}"
            )
        )
        bind.execute(
            text(
                f"ALTER DEFAULT PRIVILEGES IN SCHEMA public "
                f"GRANT USAGE, SELECT ON SEQUENCES TO {role_name}"
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    bind.execute(text("SELECT pg_advisory_xact_lock(748392011)"))
    insp = inspect(bind)

    for t in TENANT_TABLES + ["finding_history"]:
        for action in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            bind.execute(text(f"DROP POLICY IF EXISTS rls_{t}_{action.lower()} ON {t}"))
        bind.execute(text(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY"))
        bind.execute(text(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY"))

    for tbl, idx_name in [
        ("findings", "ix_findings_org_created"),
        ("findings", "ix_findings_org_severity"),
        ("scan_jobs", "ix_scan_jobs_org_status"),
        ("audit_logs", "ix_audit_logs_org_created"),
        ("correlated_findings", "ix_correlated_org_score"),
    ]:
        if _has_index(insp, tbl, idx_name):
            bind.execute(text(f"DROP INDEX {idx_name}"))

    if _has_unique(insp, "findings", ["organization_id", "fingerprint"]):
        bind.execute(text("ALTER TABLE findings DROP CONSTRAINT IF EXISTS uq_findings_org_fingerprint"))

    for t in NOT_NULL_ORG_TABLES:
        bind.execute(text(f"ALTER TABLE {t} ALTER COLUMN organization_id DROP NOT NULL"))

    bind.execute(text("ALTER TABLE scan_jobs DROP CONSTRAINT IF EXISTS fk_scan_jobs_github_event_id"))
    for t in TENANT_TABLES:
        bind.execute(text(f"ALTER TABLE {t} DROP CONSTRAINT IF EXISTS fk_{t}_organization_id"))
