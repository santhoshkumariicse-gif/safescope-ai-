"""
Transaction-scoped PostgreSQL Row-Level Security (RLS) context helpers.

Design:
  - Uses `set_config(..., is_local=true)` (identical to `SET LOCAL`), so tenant
    context is ALWAYS scoped strictly to the current PostgreSQL transaction.
  - Registers a SQLAlchemy `after_begin` listener on `Session` so that after
    `commit()` / `rollback()` inside a single FastAPI request or Celery job,
    the next transaction automatically re-applies the active session's tenant
    context (preventing `db.refresh()` or follow-up queries from failing closed).
  - On pool checkin, connections are rolled back cleanly and session.info is
    never stored on the underlying DBAPI connection.
  - On SQLite (local unit tests), helpers remain clean no-ops while recording
    the active context on `session.info` for assertion tests.
"""
import logging
from contextlib import contextmanager
from typing import Generator
from sqlalchemy import event, text
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

_INFO_ORG = "rls_org_id"
_INFO_BYPASS = "rls_bypass"
_INFO_REASON = "rls_bypass_reason"


def _is_postgres(db: Session) -> bool:
    bind = db.get_bind()
    return bind is not None and bind.dialect.name == "postgresql"


def _apply_gucs_to_conn(connection, org_id: int | None, bypass: bool) -> None:
    if connection.dialect.name != "postgresql":
        return
    if bypass:
        connection.execute(text("SELECT set_config('app.rls_bypass', 'on', true)"))
        connection.execute(text("SELECT set_config('app.current_org_id', '', true)"))
    elif org_id is not None:
        connection.execute(text("SELECT set_config('app.rls_bypass', 'off', true)"))
        connection.execute(text("SELECT set_config('app.current_org_id', :oid, true)"), {"oid": str(int(org_id))})
    else:
        connection.execute(text("SELECT set_config('app.rls_bypass', 'off', true)"))
        connection.execute(text("SELECT set_config('app.current_org_id', '', true)"))


@event.listens_for(Session, "after_begin")
def _reapply_rls_after_begin(session: Session, transaction, connection) -> None:
    """Automatically reapply tenant/bypass GUC at the start of every new transaction."""
    if connection.dialect.name != "postgresql":
        return
    bypass = bool(session.info.get(_INFO_BYPASS, False))
    org_id = session.info.get(_INFO_ORG)
    if bypass or org_id is not None:
        _apply_gucs_to_conn(connection, org_id=org_id, bypass=bypass)


def set_tenant_context(db: Session, organization_id: int) -> None:
    """Lock the session strictly to one organization_id and disable RLS bypass."""
    if organization_id is None or isinstance(organization_id, bool) or int(organization_id) <= 0:
        raise ValueError("A valid positive organization_id is required for tenant context.")
    oid = int(organization_id)
    db.info[_INFO_BYPASS] = False
    db.info[_INFO_REASON] = None
    db.info[_INFO_ORG] = oid
    if _is_postgres(db):
        conn = db.connection()
        _apply_gucs_to_conn(conn, org_id=oid, bypass=False)


def set_rls_bypass(db: Session, reason: str) -> None:
    """Enable controlled transaction-local RLS bypass for pre-auth or webhook dispatch only."""
    if not reason or not reason.strip():
        raise ValueError("An explicit reason is required to enable RLS bypass.")
    clean_reason = reason.strip()[:120]
    db.info[_INFO_ORG] = None
    db.info[_INFO_BYPASS] = True
    db.info[_INFO_REASON] = clean_reason
    logger.debug("RLS bypass enabled (transaction-local): reason=%s", clean_reason)
    if _is_postgres(db):
        conn = db.connection()
        _apply_gucs_to_conn(conn, org_id=None, bypass=True)


def clear_rls_context(db: Session) -> None:
    """Clear any tenant or bypass context (session returns to fail-closed state)."""
    db.info[_INFO_ORG] = None
    db.info[_INFO_BYPASS] = False
    db.info[_INFO_REASON] = None
    if _is_postgres(db) and db.in_transaction():
        conn = db.connection()
        _apply_gucs_to_conn(conn, org_id=None, bypass=False)


@contextmanager
def tenant_session(organization_id: int) -> Generator[Session, None, None]:
    """Open an isolated DB session locked to `organization_id` with guaranteed cleanup."""
    from app.core.database import SessionLocal

    db = SessionLocal()
    try:
        set_tenant_context(db, organization_id)
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        clear_rls_context(db)
        db.close()


@contextmanager
def system_bypass_session(reason: str) -> Generator[Session, None, None]:
    """Open an audited transaction-local bypass session for system/pre-auth tasks only."""
    from app.core.database import SessionLocal

    db = SessionLocal()
    try:
        set_rls_bypass(db, reason=reason)
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        clear_rls_context(db)
        db.close()
