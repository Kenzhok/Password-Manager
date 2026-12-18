from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from database.db import get_db


def utcnow_str() -> str:
    """Return current UTC timestamp formatted for SQLite DATETIME storage."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def parse_utc_str(value: str | datetime | None) -> datetime | None:
    """Parse a SQLite DATETIME string or datetime into a UTC-aware datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def get_user_by_username(username: str, db: sqlite3.Connection | None = None) -> sqlite3.Row | None:
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM Users WHERE username = ?",
        (username,),
    ).fetchone()


def get_user_by_id(user_id: int, db: sqlite3.Connection | None = None) -> sqlite3.Row | None:
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM Users WHERE user_id = ?",
        (user_id,),
    ).fetchone()


def create_user_with_vault_key(
    username: str,
    password_hash: str,
    wrapped_vault_key: bytes,
    wrap_nonce: bytes,
    kdf_salt: bytes,
    kdf_params: str,
    db: sqlite3.Connection | None = None,
) -> int:
    """Create a user and their wrapped vault key record."""
    conn = db or get_db()
    now = utcnow_str()
    cursor = conn.execute(
        """
        INSERT INTO Users (username, password_hash, failed_attempts, timeout_minutes, created_at)
        VALUES (?, ?, 0, 5, ?)
        """,
        (username, password_hash, now),
    )
    user_id = int(cursor.lastrowid)
    conn.execute(
        """
        INSERT INTO Vault_Keys (user_id, wrapped_vault_key, wrap_nonce, kdf_salt, kdf_params, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, wrapped_vault_key, wrap_nonce, kdf_salt, kdf_params, now),
    )
    return user_id


def get_vault_key_row(user_id: int, db: sqlite3.Connection | None = None) -> sqlite3.Row | None:
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM Vault_Keys WHERE user_id = ?",
        (user_id,),
    ).fetchone()


def is_user_locked_out(user: sqlite3.Row) -> bool:
    lockout_until = parse_utc_str(user["lockout_until"])
    if lockout_until is None:
        return False
    return datetime.now(timezone.utc) < lockout_until


def record_failed_attempt(
    user_id: int,
    max_attempts: int = 5,
    lockout_minutes: int = 5,
    db: sqlite3.Connection | None = None,
) -> None:
    conn = db or get_db()
    user = get_user_by_id(user_id, conn)
    if user is None:
        return
    attempts = int(user["failed_attempts"]) + 1
    lockout_until: str | None = None
    if attempts >= max_attempts:
        lockout_until = (datetime.now(timezone.utc) + timedelta(minutes=lockout_minutes)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    conn.execute(
        "UPDATE Users SET failed_attempts = ?, lockout_until = ? WHERE user_id = ?",
        (attempts, lockout_until, user_id),
    )
    conn.commit()


def reset_failed_attempts(user_id: int, db: sqlite3.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE Users SET failed_attempts = 0, lockout_until = NULL WHERE user_id = ?",
        (user_id,),
    )
    conn.commit()


def update_timeout_minutes(
    user_id: int, timeout_minutes: int, db: sqlite3.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE Users SET timeout_minutes = ? WHERE user_id = ?",
        (timeout_minutes, user_id),
    )
    conn.commit()


def create_session_record(
    session_id: str,
    user_id: int,
    vault_unlocked: bool = False,
    db: sqlite3.Connection | None = None,
) -> None:
    conn = db or get_db()
    now = utcnow_str()
    conn.execute(
        """
        INSERT INTO Sessions (session_id, user_id, vault_unlocked, created_at, last_activity_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (session_id, user_id, 1 if vault_unlocked else 0, now, now),
    )
    conn.commit()


def get_session_record(
    session_id: str, db: sqlite3.Connection | None = None
) -> sqlite3.Row | None:
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM Sessions WHERE session_id = ?",
        (session_id,),
    ).fetchone()


def set_session_unlocked(
    session_id: str, unlocked: bool, db: sqlite3.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE Sessions SET vault_unlocked = ?, last_activity_at = ? WHERE session_id = ?",
        (1 if unlocked else 0, utcnow_str(), session_id),
    )
    conn.commit()


def touch_session_activity(session_id: str, db: sqlite3.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE Sessions SET last_activity_at = ? WHERE session_id = ?",
        (utcnow_str(), session_id),
    )
    conn.commit()


def delete_session_record(session_id: str, db: sqlite3.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute("DELETE FROM Sessions WHERE session_id = ?", (session_id,))
    conn.commit()


def get_totp_record(user_id: int, db: sqlite3.Connection | None = None) -> sqlite3.Row | None:
    conn = db or get_db()
    return conn.execute("SELECT * FROM TOTP WHERE user_id = ?", (user_id,)).fetchone()


def upsert_totp_secret(
    user_id: int,
    secret_encrypted: bytes,
    secret_nonce: bytes,
    is_active: bool = False,
    db: sqlite3.Connection | None = None,
) -> None:
    conn = db or get_db()
    now = utcnow_str()
    conn.execute(
        """
        INSERT INTO TOTP (user_id, secret_encrypted, secret_nonce, is_active, last_used_step, created_at)
        VALUES (?, ?, ?, ?, NULL, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            secret_encrypted = excluded.secret_encrypted,
            secret_nonce = excluded.secret_nonce,
            is_active = excluded.is_active,
            last_used_step = NULL
        """,
        (user_id, secret_encrypted, secret_nonce, 1 if is_active else 0, now),
    )
    conn.commit()


def activate_totp(
    user_id: int, last_used_step: int, db: sqlite3.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE TOTP SET is_active = 1, last_used_step = ? WHERE user_id = ?",
        (last_used_step, user_id),
    )
    conn.commit()


def deactivate_totp(user_id: int, db: sqlite3.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute("DELETE FROM TOTP WHERE user_id = ?", (user_id,))
    conn.commit()


def update_totp_last_used_step(
    user_id: int, step: int, db: sqlite3.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE TOTP SET last_used_step = ? WHERE user_id = ?",
        (step, user_id),
    )
    conn.commit()


def replace_recovery_codes(
    user_id: int, code_hashes: list[str], db: sqlite3.Connection | None = None
) -> None:
    conn = db or get_db()
    now = utcnow_str()
    conn.execute("DELETE FROM Recovery_Codes WHERE user_id = ?", (user_id,))
    conn.executemany(
        """
        INSERT INTO Recovery_Codes (user_id, code_hash, is_used, created_at)
        VALUES (?, ?, 0, ?)
        """,
        [(user_id, h, now) for h in code_hashes],
    )
    conn.commit()


def get_unused_recovery_codes(
    user_id: int, db: sqlite3.Connection | None = None
) -> list[sqlite3.Row]:
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM Recovery_Codes WHERE user_id = ? AND is_used = 0",
        (user_id,),
    ).fetchall()


def mark_recovery_code_used(code_id: int, db: sqlite3.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE Recovery_Codes SET is_used = 1, used_at = ? WHERE code_id = ?",
        (utcnow_str(), code_id),
    )
    conn.commit()
