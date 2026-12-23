"""SQLAlchemy 2.0 database engine, session management, and dialect helpers.

Supports SQLite for friction-free local development (enforcing foreign key cascades
and WAL journaling) and PostgreSQL with pooled connections for production deployments.
"""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import Settings, get_settings


class Base(DeclarativeBase):
    """Shared SQLAlchemy declarative base for all ORM entities."""


def create_db_engine(settings: Settings | None = None) -> Engine:
    """Create a configured SQLAlchemy Engine for SQLite or PostgreSQL."""
    cfg = settings or get_settings()
    connect_args: dict[str, Any] = {}
    engine_kwargs: dict[str, Any] = {"future": True, "pool_pre_ping": True}

    if cfg.is_sqlite:
        # SQLite requires check_same_thread=False for FastAPI threadpool execution.
        connect_args["check_same_thread"] = False
    else:
        engine_kwargs["pool_size"] = cfg.DB_POOL_SIZE
        engine_kwargs["max_overflow"] = cfg.DB_MAX_OVERFLOW

    engine = create_engine(cfg.DATABASE_URL, connect_args=connect_args, **engine_kwargs)

    if cfg.is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            # SQLite disables foreign key cascades by default unless enabled per connection.
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.close()

    return engine


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    """Return the lazily initialized global SQLAlchemy engine."""
    global _engine
    if _engine is None:
        _engine = create_db_engine()
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Return the global sessionmaker bound to the active engine."""
    global _SessionLocal
    if _SessionLocal is None:
        _SessionLocal = sessionmaker(
            bind=get_engine(),
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
    return _SessionLocal


def reset_db_globals() -> None:
    """Dispose and reset cached engine/sessionmaker (used when switching DB URLs in tests)."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None


def init_db(target_engine: Engine | None = None) -> None:
    """Import all ORM models and create missing tables idempotently."""
    import app.models  # noqa: F401  # Registers ORM metadata before create_all.

    eng = target_engine or get_engine()
    Base.metadata.create_all(bind=eng)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a transactional database session per request."""
    session_factory = get_session_factory()
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def ping_database(db: Session) -> bool:
    """Verify database connectivity via a lightweight SELECT 1 probe."""
    try:
        db.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
