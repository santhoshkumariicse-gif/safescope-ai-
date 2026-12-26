"""Phase 6: per-repository webhook routing & website ownership challenges with RLS.

Revision ID: 0003_phase6_webhooks_ownership
Revises: 0002_phase3_integrity_and_rls
Create Date: 2026-12-26
"""
import os
import re
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect, text

revision: str = "0003_phase6_webhooks_ownership"
down_revision: Union[str, None] = "0002_phase3_integrity_and_rls"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ORG_POLICY_EXPR = (
    "(current_setting('app.rls_bypass', true) = 'on' "
    "OR organization_id = NULLIF(current_setting('app.current_org_id', true), '')::integer)"
)


def _add_col_if_missing(bind, table: str, name: str, ddl: str) -> None:
    cols = {c["name"] for c in inspect(bind).get_columns(table)}
    if name not in cols:
        bind.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    if is_pg:
        bind.execute(text("SELECT pg_advisory_xact_lock(748392011)"))

    bool_true = "TRUE" if is_pg else "1"
    ts_type = "TIMESTAMPTZ" if is_pg else "DATETIME"

    # Repositories additive columns (non-destructive)
    _add_col_if_missing(bind, "repositories", "github_repo_id", "BIGINT")
    _add_col_if_missing(bind, "repositories", "github_owner_login", "VARCHAR(120)")
    _add_col_if_missing(bind, "repositories", "webhook_route_id", "VARCHAR(64)")
    _add_col_if_missing(bind, "repositories", "webhook_secret_encrypted", "TEXT")
    _add_col_if_missing(bind, "repositories", "webhook_previous_secret_encrypted", "TEXT")
    _add_col_if_missing(bind, "repositories", "is_active", f"BOOLEAN NOT NULL DEFAULT {bool_true}")

    # Websites additive columns (non-destructive)
    _add_col_if_missing(bind, "websites", "normalized_hostname", "VARCHAR(255)")
    _add_col_if_missing(bind, "websites", "verification_method", "VARCHAR(30)")
    _add_col_if_missing(bind, "websites", "verified_at", ts_type)
    _add_col_if_missing(bind, "websites", "is_active", f"BOOLEAN NOT NULL DEFAULT {bool_true}")

    insp = inspect(bind)
    if "website_verification_challenges" not in insp.get_table_names():
        op.create_table(
            "website_verification_challenges",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("website_id", sa.Integer(), sa.ForeignKey("websites.id", ondelete="CASCADE"), nullable=False),
            sa.Column("hostname", sa.String(length=255), nullable=False),
            sa.Column("method", sa.String(length=30), nullable=False),
            sa.Column("token_hash", sa.String(length=128), nullable=False, unique=True),
            sa.Column("record_name", sa.String(length=255), nullable=True),
            sa.Column("challenge_url", sa.String(length=500), nullable=True),
            sa.Column("status", sa.String(length=30), nullable=False, server_default="pending"),
            sa.Column("last_error", sa.String(length=300), nullable=True),
            sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_by_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        )

    if is_pg:
        insp = inspect(bind)
        repo_uqs = {tuple(sorted(u["column_names"] or [])) for u in insp.get_unique_constraints("repositories")}
        if ("github_repo_id", "organization_id") not in repo_uqs:
            bind.execute(
                text(
                    "ALTER TABLE repositories ADD CONSTRAINT uq_repos_org_github_repo_id "
                    "UNIQUE (organization_id, github_repo_id)"
                )
            )
        repo_idxs = {ix["name"] for ix in insp.get_indexes("repositories")}
        if "ix_repositories_webhook_route_id" not in repo_idxs:
            bind.execute(text("CREATE UNIQUE INDEX ix_repositories_webhook_route_id ON repositories (webhook_route_id)"))
        if "ix_repositories_github_repo_id" not in repo_idxs:
            bind.execute(text("CREATE INDEX ix_repositories_github_repo_id ON repositories (github_repo_id)"))

        site_idxs = {ix["name"] for ix in insp.get_indexes("websites")}
        if "ix_websites_normalized_hostname" not in site_idxs:
            bind.execute(text("CREATE INDEX ix_websites_normalized_hostname ON websites (normalized_hostname)"))

        ch_idxs = {ix["name"] for ix in insp.get_indexes("website_verification_challenges")}
        for name, cols in [
            ("ix_wvc_org_id", "(organization_id)"),
            ("ix_wvc_website_id", "(website_id)"),
            ("ix_wvc_hostname", "(hostname)"),
            ("ix_wvc_status", "(status)"),
            ("ix_wvc_expires_at", "(expires_at)"),
        ]:
            if name not in ch_idxs:
                bind.execute(text(f"CREATE INDEX {name} ON website_verification_challenges {cols}"))

        # Enable & force fail-closed RLS on website_verification_challenges
        bind.execute(text("ALTER TABLE website_verification_challenges ENABLE ROW LEVEL SECURITY"))
        bind.execute(text("ALTER TABLE website_verification_challenges FORCE ROW LEVEL SECURITY"))
        for action in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            pol = f"rls_wvc_{action.lower()}"
            bind.execute(text(f"DROP POLICY IF EXISTS {pol} ON website_verification_challenges"))
            if action == "SELECT":
                bind.execute(text(f"CREATE POLICY {pol} ON website_verification_challenges FOR SELECT USING {ORG_POLICY_EXPR}"))
            elif action == "INSERT":
                bind.execute(text(f"CREATE POLICY {pol} ON website_verification_challenges FOR INSERT WITH CHECK {ORG_POLICY_EXPR}"))
            elif action == "UPDATE":
                bind.execute(
                    text(
                        f"CREATE POLICY {pol} ON website_verification_challenges FOR UPDATE "
                        f"USING {ORG_POLICY_EXPR} WITH CHECK {ORG_POLICY_EXPR}"
                    )
                )
            else:
                bind.execute(text(f"CREATE POLICY {pol} ON website_verification_challenges FOR DELETE USING {ORG_POLICY_EXPR}"))

        role_name = os.environ.get("APP_DB_ROLE", "safescope_app")
        if re.fullmatch(r"[a-z_][a-z0-9_]{2,40}", role_name):
            exists = bind.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role_name}).scalar()
            if exists:
                bind.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE website_verification_challenges TO {role_name}"))
                bind.execute(text(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role_name}"))


def downgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    if is_pg:
        bind.execute(text("SELECT pg_advisory_xact_lock(748392011)"))
        for action in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            bind.execute(text(f"DROP POLICY IF EXISTS rls_wvc_{action.lower()} ON website_verification_challenges"))
        bind.execute(text("ALTER TABLE website_verification_challenges NO FORCE ROW LEVEL SECURITY"))
        bind.execute(text("ALTER TABLE website_verification_challenges DISABLE ROW LEVEL SECURITY"))

    if "website_verification_challenges" in inspect(bind).get_table_names():
        op.drop_table("website_verification_challenges")

    if is_pg:
        bind.execute(text("DROP INDEX IF EXISTS ix_websites_normalized_hostname"))
        bind.execute(text("DROP INDEX IF EXISTS ix_repositories_github_repo_id"))
        bind.execute(text("DROP INDEX IF EXISTS ix_repositories_webhook_route_id"))
        bind.execute(text("ALTER TABLE repositories DROP CONSTRAINT IF EXISTS uq_repos_org_github_repo_id"))
        for col in ("is_active", "verified_at", "verification_method", "normalized_hostname"):
            bind.execute(text(f"ALTER TABLE websites DROP COLUMN IF EXISTS {col}"))
        for col in (
            "is_active",
            "webhook_previous_secret_encrypted",
            "webhook_secret_encrypted",
            "webhook_route_id",
            "github_owner_login",
            "github_repo_id",
        ):
            bind.execute(text(f"ALTER TABLE repositories DROP COLUMN IF EXISTS {col}"))
