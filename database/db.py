from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from flask import current_app, g

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    """Open a SQLite 3 connection with foreign keys enabled and Row factory."""
    resolved_path = db_path or current_app.config["DATABASE_PATH"]
    if resolved_path != ":memory:":
        parent = os.path.dirname(os.path.abspath(resolved_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(resolved_path, detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def get_db() -> sqlite3.Connection:
    """Get or create the per-request SQLite connection stored on Flask's g."""
    if "db" not in g:
        g.db = get_connection()
    return g.db


def close_db(_exception: BaseException | None = None) -> None:
    """Close the per-request SQLite connection if present."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(db_path: str | None = None) -> None:
    """Initialize all database tables from schema.sql."""
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = get_connection(db_path)
    try:
        conn.executescript(schema_sql)
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.commit()
    finally:
        conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection | None = None) -> Iterator[sqlite3.Connection]:
    """Execute a block inside an explicit SQLite transaction.

    Commits on clean exit and rolls back on any exception.
    """
    db = conn if conn is not None else get_db()
    try:
        db.execute("BEGIN")
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
