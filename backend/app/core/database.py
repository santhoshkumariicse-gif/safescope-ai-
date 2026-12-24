import logging
from typing import Generator
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from app.core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _ensure_column(conn, table_name: str, col_name: str, col_ddl: str) -> None:
    cols = {c["name"] for c in inspect(conn).get_columns(table_name)}
    if col_name not in cols:
        conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}"))
        logger.info("Schema migration: added %s.%s", table_name, col_name)


def init_db() -> None:
    # Ensure all ORM models are imported before creating tables
    from app.models import models  # noqa: F401
    Base.metadata.create_all(bind=engine)

    # Idempotent additive migrations for upgrading existing v0.x SQLite/PostgreSQL databases safely
    bool_false = "FALSE" if engine.dialect.name == "postgresql" else "0"
    with engine.begin() as conn:
        for tbl in (
            "users",
            "repositories",
            "websites",
            "github_events",
            "scan_jobs",
            "findings",
            "correlated_findings",
            "reports",
            "audit_logs",
        ):
            _ensure_column(conn, tbl, "organization_id", "INTEGER")
        _ensure_column(conn, "users", "token_version", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "scan_jobs", "branch", "VARCHAR(120)")
        _ensure_column(conn, "scan_jobs", "commit_sha", "VARCHAR(64)")
        _ensure_column(conn, "scan_jobs", "github_event_id", "INTEGER")
        _ensure_column(conn, "scan_jobs", "retry_count", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "scan_jobs", "cancel_requested", f"BOOLEAN NOT NULL DEFAULT {bool_false}")
        _ensure_column(conn, "findings", "commit_sha", "VARCHAR(64)")

    # Ensure a default organization exists and backfill any pre-org rows without losing data
    db = SessionLocal()
    try:
        default_org = db.query(models.Organization).filter(models.Organization.slug == "default").first()
        if not default_org:
            default_org = models.Organization(name="Default Organization", slug="default")
            db.add(default_org)
            db.commit()
            db.refresh(default_org)
        for model in (
            models.User,
            models.Repository,
            models.Website,
            models.GitHubEvent,
            models.ScanJob,
            models.Finding,
            models.CorrelatedFinding,
            models.Report,
            models.AuditLog,
        ):
            db.query(model).filter(model.organization_id.is_(None)).update(
                {"organization_id": default_org.id},
                synchronize_session=False,
            )
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Default organization backfill failed")
    finally:
        db.close()
