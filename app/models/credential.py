from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from database.db import get_db


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def list_credentials_for_user(
    user_id: int, db: sqlite3.Connection | None = None
) -> list[sqlite3.Row]:
    conn = db or get_db()
    return conn.execute(
        """
        SELECT credential_id, user_id, key_id, encrypted_record, nonce, created_at, updated_at
        FROM Credentials
        WHERE user_id = ?
        ORDER BY credential_id DESC
        """,
        (user_id,),
    ).fetchall()


def get_credential_for_user(
    credential_id: int, user_id: int, db: sqlite3.Connection | None = None
) -> sqlite3.Row | None:
    conn = db or get_db()
    return conn.execute(
        """
        SELECT credential_id, user_id, key_id, encrypted_record, nonce, created_at, updated_at
        FROM Credentials
        WHERE credential_id = ? AND user_id = ?
        """,
        (credential_id, user_id),
    ).fetchone()


def create_credential(
    user_id: int,
    key_id: int,
    encrypted_record: bytes,
    nonce: bytes,
    db: sqlite3.Connection | None = None,
) -> int:
    conn = db or get_db()
    now = _utcnow()
    cursor = conn.execute(
        """
        INSERT INTO Credentials (user_id, key_id, encrypted_record, nonce, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, key_id, encrypted_record, nonce, now, now),
    )
    conn.commit()
    return int(cursor.lastrowid)


def update_credential(
    credential_id: int,
    user_id: int,
    encrypted_record: bytes,
    nonce: bytes,
    db: sqlite3.Connection | None = None,
) -> bool:
    conn = db or get_db()
    cursor = conn.execute(
        """
        UPDATE Credentials
        SET encrypted_record = ?, nonce = ?, updated_at = ?
        WHERE credential_id = ? AND user_id = ?
        """,
        (encrypted_record, nonce, _utcnow(), credential_id, user_id),
    )
    conn.commit()
    return cursor.rowcount > 0


def delete_credential(
    credential_id: int, user_id: int, db: sqlite3.Connection | None = None
) -> bool:
    conn = db or get_db()
    cursor = conn.execute(
        "DELETE FROM Credentials WHERE credential_id = ? AND user_id = ?",
        (credential_id, user_id),
    )
    conn.commit()
    return cursor.rowcount > 0


def replace_all_credentials_in_tx(
    conn: sqlite3.Connection,
    user_id: int,
    key_id: int,
    records: list[tuple[bytes, bytes]],
) -> None:
    """Replace all credentials for a user inside an existing transaction."""
    now = _utcnow()
    conn.execute("DELETE FROM Credentials WHERE user_id = ?", (user_id,))
    conn.executemany(
        """
        INSERT INTO Credentials (user_id, key_id, encrypted_record, nonce, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        [(user_id, key_id, enc_rec, nonce, now, now) for enc_rec, nonce in records],
    )
