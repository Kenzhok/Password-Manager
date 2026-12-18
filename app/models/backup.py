from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from database.db import get_db


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_cloud_storage_for_user(
    user_id: int, db: sqlite3.Connection | None = None
) -> sqlite3.Row | None:
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM Cloud_Storage WHERE user_id = ?",
        (user_id,),
    ).fetchone()


def create_cloud_storage_for_user(
    user_id: int, folder_path: str, db: sqlite3.Connection | None = None
) -> int:
    conn = db or get_db()
    cursor = conn.execute(
        """
        INSERT INTO Cloud_Storage (user_id, provider, folder_path, created_at)
        VALUES (?, 'Nextcloud', ?, ?)
        """,
        (user_id, folder_path, _utcnow()),
    )
    conn.commit()
    return int(cursor.lastrowid)


def create_backup_record(
    user_id: int,
    storage_id: int,
    remote_path: str,
    file_name: str,
    format_version: int,
    checksum_sha256: str,
    size_bytes: int,
    db: sqlite3.Connection | None = None,
) -> int:
    conn = db or get_db()
    cursor = conn.execute(
        """
        INSERT INTO Backups (
            user_id, storage_id, remote_path, file_name, format_version,
            checksum_sha256, size_bytes, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            storage_id,
            remote_path,
            file_name,
            format_version,
            checksum_sha256,
            size_bytes,
            _utcnow(),
        ),
    )
    conn.commit()
    return int(cursor.lastrowid)


def list_backups_for_user(
    user_id: int, db: sqlite3.Connection | None = None
) -> list[sqlite3.Row]:
    conn = db or get_db()
    return conn.execute(
        """
        SELECT b.backup_id, b.user_id, b.storage_id, b.remote_path, b.file_name,
               b.format_version, b.checksum_sha256, b.size_bytes, b.created_at,
               cs.folder_path
        FROM Backups b
        JOIN Cloud_Storage cs ON cs.storage_id = b.storage_id
        WHERE b.user_id = ?
        ORDER BY b.backup_id DESC
        """,
        (user_id,),
    ).fetchall()


def get_backup_for_user(
    backup_id: int, user_id: int, db: sqlite3.Connection | None = None
) -> sqlite3.Row | None:
    conn = db or get_db()
    return conn.execute(
        """
        SELECT b.backup_id, b.user_id, b.storage_id, b.remote_path, b.file_name,
               b.format_version, b.checksum_sha256, b.size_bytes, b.created_at,
               cs.folder_path
        FROM Backups b
        JOIN Cloud_Storage cs ON cs.storage_id = b.storage_id
        WHERE b.backup_id = ? AND b.user_id = ?
        """,
        (backup_id, user_id),
    ).fetchone()
