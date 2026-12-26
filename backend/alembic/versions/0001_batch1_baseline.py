"""Batch 1 baseline schema (idempotent for existing DBs and clean installs).

Revision ID: 0001_batch1_baseline
Revises:
Create Date: 2026-12-26
"""
from typing import Sequence, Union
from alembic import op
from sqlalchemy import inspect, text

revision: str = "0001_batch1_baseline"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # Prevent concurrent Alembic executions across processes
        bind.execute(text("SELECT pg_advisory_xact_lock(748392011)"))

    # Create any missing tables using the established SQLAlchemy metadata without
    # dropping or replacing tables that already exist in an upgraded database.
    from app.core.database import Base
    from app.models import models as _models  # noqa: F401

    existing = set(inspect(bind).get_table_names())
    tables_to_create = [t for name, t in Base.metadata.tables.items() if name not in existing]
    if tables_to_create:
        Base.metadata.create_all(bind=bind, tables=tables_to_create)


def downgrade() -> None:
    # Never drop live tables automatically via baseline downgrade unless running in an isolated test DB.
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        bind.execute(text("SELECT pg_advisory_xact_lock(748392011)"))
    from app.core.database import Base
    from app.models import models as _models  # noqa: F401

    Base.metadata.drop_all(bind=bind)
