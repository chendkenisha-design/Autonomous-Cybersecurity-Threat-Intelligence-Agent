"""Database engine, session management, and FastAPI dependency helpers."""

from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import PROJECT_ROOT, settings
from app.db.base import Base


def _normalize_database_url(database_url: str) -> str:
    """Resolve relative `sqlite:///./...` paths against PROJECT_ROOT so CWD never splits DBs."""
    prefix = "sqlite:///./"
    if database_url.startswith(prefix):
        rel_path = database_url[len(prefix) :]
        abs_path = (PROJECT_ROOT / rel_path).resolve()
        return f"sqlite:///{abs_path.as_posix()}"
    return database_url


def _build_engine_kwargs(database_url: str) -> dict[str, Any]:
    """Select dialect-safe connection kwargs for PostgreSQL vs SQLite."""
    if database_url.lower().startswith("sqlite"):
        return {"connect_args": {"check_same_thread": False}}
    return {
        "pool_pre_ping": True,
        "pool_size": 10,
        "max_overflow": 20,
    }


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine and enable SQLite foreign-key enforcement."""
    url = _normalize_database_url(database_url or settings.DATABASE_URL)
    db_engine = create_engine(url, future=True, **_build_engine_kwargs(url))

    if url.lower().startswith("sqlite"):

        @event.listens_for(db_engine, "connect")
        def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return db_engine


engine = create_db_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield a scoped SQLAlchemy session for FastAPI route dependencies."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db(target_engine: Engine | None = None) -> None:
    """Create all tables registered on Base.metadata (useful for dev/tests).

    For production schema changes, prefer Alembic migrations.
    """
    # Ensure ORM models are imported and registered before create_all
    from app.db import models  # noqa: F401

    Base.metadata.create_all(bind=target_engine or engine)
