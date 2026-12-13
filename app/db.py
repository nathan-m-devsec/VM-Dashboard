"""Engine, session and Base. The ORM boundary — swap SQLite for Postgres here."""
from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings

log = logging.getLogger("exposurewall.db")

engine = create_engine(
    settings.db_url,
    future=True,
    # The app server holds a long-lived connection while the collect/resolve
    # jobs write from another process. Under SQLite's default rollback journal
    # that produces "database is locked" the moment a job runs while the wall
    # is open - which is the normal way this thing is used.
    connect_args={"check_same_thread": False, "timeout": 30.0},
)


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_connection, _record):
    """WAL so readers never block the writer, and vice versa.

    Without this, opening the dashboard while a collection runs fails. WAL lets
    the server keep reading the last committed state while a job writes.
    """
    cursor = dbapi_connection.cursor()
    # busy_timeout FIRST. Switching journal mode needs a brief exclusive lock,
    # so without a timeout already in force this very statement fails with
    # "database is locked" whenever another process holds the file.
    cursor.execute("PRAGMA busy_timeout=30000")
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
    except Exception:  # noqa: BLE001
        # Already-open connections elsewhere can block the switch. The timeout
        # above still applies, so degrade rather than refuse to start.
        pass
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.close()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


class Base(DeclarativeBase):
    pass


# Indexes this app once created and has since withdrawn. _add_missing_indexes
# only ever adds, so without this a retired index would stay in every existing
# database forever -- and keep being chosen by the planner.
RETIRED_INDEXES = (
    # Made the Wall's DISTINCT-hostname queries ~7x slower. See Asset.
    "ix_asset_host_scanned",
)


def init_db() -> None:
    from app import models  # noqa: F401  (registers mappers)

    Base.metadata.create_all(engine)
    _add_missing_columns()
    _drop_retired_indexes()
    _add_missing_indexes()


def _drop_retired_indexes() -> None:
    from sqlalchemy import text

    with engine.begin() as conn:
        for name in RETIRED_INDEXES:
            conn.execute(text(f'DROP INDEX IF EXISTS "{name}"'))


def _add_missing_columns() -> None:
    """Add columns that exist on the model but not yet in the file.

    SQLite and no Alembic yet, so new nullable columns are added in place
    rather than requiring the database to be rebuilt - which would throw away
    the human decisions this release is adding.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if table.name not in inspector.get_table_names():
                continue
            existing = {c["name"] for c in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in existing:
                    continue
                col_type = column.type.compile(engine.dialect)
                default = ""
                if column.default is not None and getattr(column.default, "arg", None) is not None:
                    arg = column.default.arg
                    if isinstance(arg, str):
                        default = f" DEFAULT '{arg}'"
                    elif isinstance(arg, (int, float)):
                        default = f" DEFAULT {arg}"
                conn.execute(
                    text(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {col_type}{default}')
                )


def _add_missing_indexes() -> None:
    """Create indexes the models declare but the file does not have yet.

    `create_all` only builds indexes for tables it CREATES, so adding an index
    to an existing model is silently a no-op on any database that already has
    the table - which is every real one. The board ran that way: item_disposition
    carried no index at all while every page joined it.

    Safe to run on every start. Creating an index changes no row, and the
    slowest of these builds in under a second on the current data.
    """
    from sqlalchemy import inspect

    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    for table in Base.metadata.sorted_tables:
        if table.name not in tables:
            continue
        have = {i["name"] for i in inspector.get_indexes(table.name)}
        for index in table.indexes:
            if index.name in have:
                continue
            log.info("creating index %s on %s", index.name, table.name)
            index.create(bind=engine)


@contextmanager
def session_scope() -> Iterator[Session]:
    s = SessionLocal()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def get_session() -> Iterator[Session]:
    """FastAPI dependency."""
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()
