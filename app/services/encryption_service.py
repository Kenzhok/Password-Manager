from __future__ import annotations

import json
import os
import threading
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from argon2.low_level import Type as LowLevelType
from argon2.low_level import hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Argon2id parameters (minimum 64 MiB memory, time_cost=3, parallelism=4, 16-byte salt)
ARGON2_MEMORY_COST = 65536  # KiB (64 MiB)
ARGON2_TIME_COST = 3
ARGON2_PARALLELISM = 4
ARGON2_HASH_LEN = 32  # 256-bit key
ARGON2_SALT_LEN = 16  # 128-bit salt
AES_GCM_NONCE_LEN = 12  # 96-bit nonce
AES_KEY_LEN = 32  # 256-bit key

DEFAULT_KDF_PARAMS: dict[str, Any] = {
    "algorithm": "argon2id",
    "memory_cost": ARGON2_MEMORY_COST,
    "time_cost": ARGON2_TIME_COST,
    "parallelism": ARGON2_PARALLELISM,
    "hash_len": ARGON2_HASH_LEN,
    "salt_len": ARGON2_SALT_LEN,
}

_PASSWORD_HASHER = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LEN,
    salt_len=ARGON2_SALT_LEN,
    type=Type.ID,
)

# Server-side in-memory key stores (never persisted to SQLite, cookies, or logs)
_KEY_STORE_LOCK = threading.Lock()
_VAULT_KEY_STORE: dict[str, bytes] = {}
_PENDING_KEY_STORE: dict[str, bytes] = {}


def hash_password(password: str) -> str:
    """Hash a master password or recovery code using Argon2id with a random 16-byte salt."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password/code against an Argon2id hash."""
    if not password or not password_hash:
        return False
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_kdf_salt() -> bytes:
    """Generate a fresh 128-bit (16-byte) random salt for KEK derivation."""
    return os.urandom(ARGON2_SALT_LEN)


def get_default_kdf_params_json() -> str:
    """Return the default Argon2id KDF parameters serialized as JSON."""
    return json.dumps(DEFAULT_KDF_PARAMS, sort_keys=True)


def derive_kek(
    master_password: str,
    kdf_salt: bytes,
    kdf_params: str | dict[str, Any] | None = None,
) -> bytes:
    """Derive a 256-bit Key Encryption Key (KEK) from master password and salt via Argon2id."""
    if len(kdf_salt) < ARGON2_SALT_LEN:
        raise ValueError("KDF salt must be at least 16 bytes.")

    params = dict(DEFAULT_KDF_PARAMS)
    if kdf_params is not None:
        parsed = json.loads(kdf_params) if isinstance(kdf_params, str) else dict(kdf_params)
        if parsed.get("algorithm", "argon2id").lower() != "argon2id":
            raise ValueError("Unsupported KDF algorithm.")
        params.update(parsed)

    memory_cost = int(params["memory_cost"])
    time_cost = int(params["time_cost"])
    parallelism = int(params["parallelism"])
    hash_len = int(params["hash_len"])

    if memory_cost < ARGON2_MEMORY_COST or time_cost < ARGON2_TIME_COST or parallelism < ARGON2_PARALLELISM:
        raise ValueError("KDF parameters do not meet minimum security requirements.")
    if hash_len != AES_KEY_LEN:
        raise ValueError("KEK length must be 32 bytes (256 bits).")

    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=kdf_salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=hash_len,
        type=LowLevelType.ID,
    )


def generate_vault_key() -> bytes:
    """Generate a random 256-bit (32-byte) vault encryption key."""
    return os.urandom(AES_KEY_LEN)


def encrypt_bytes(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """Encrypt arbitrary bytes using AES-256-GCM with a fresh random 96-bit nonce."""
    if len(key) != AES_KEY_LEN:
        raise ValueError("Encryption key must be 32 bytes.")
    nonce = os.urandom(AES_GCM_NONCE_LEN)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return ciphertext, nonce


def decrypt_bytes(ciphertext: bytes, nonce: bytes, key: bytes) -> bytes:
    """Decrypt AES-256-GCM ciphertext and verify its authentication tag."""
    if len(key) != AES_KEY_LEN:
        raise ValueError("Decryption key must be 32 bytes.")
    if len(nonce) != AES_GCM_NONCE_LEN:
        raise ValueError("Nonce must be 12 bytes.")
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)


def wrap_vault_key(vault_key: bytes, kek: bytes) -> tuple[bytes, bytes]:
    """Wrap the 256-bit vault key with the derived KEK using AES-256-GCM."""
    return encrypt_bytes(vault_key, kek)


def unwrap_vault_key(wrapped_vault_key: bytes, wrap_nonce: bytes, kek: bytes) -> bytes:
    """Unwrap the vault key using the KEK; raises InvalidTag on tamper or wrong password."""
    return decrypt_bytes(wrapped_vault_key, wrap_nonce, kek)


def encrypt_record(record: dict[str, str], vault_key: bytes) -> tuple[bytes, bytes]:
    """Encrypt a credential record dict ({name, username, password}) with a fresh nonce."""
    payload = json.dumps(
        {
            "name": record["name"],
            "username": record["username"],
            "password": record["password"],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    return encrypt_bytes(payload, vault_key)


def decrypt_record(encrypted_record: bytes, nonce: bytes, vault_key: bytes) -> dict[str, str]:
    """Decrypt and validate a credential record using AES-256-GCM."""
    plaintext = decrypt_bytes(encrypted_record, nonce, vault_key)
    data = json.loads(plaintext.decode("utf-8"))
    return {
        "name": str(data["name"]),
        "username": str(data["username"]),
        "password": str(data["password"]),
    }


def store_key(session_id: str, vault_key: bytes) -> None:
    """Store an unwrapped vault key in the server-side in-memory dictionary."""
    if not session_id:
        raise ValueError("session_id is required.")
    with _KEY_STORE_LOCK:
        _VAULT_KEY_STORE[session_id] = vault_key


def get_key(session_id: str | None) -> bytes | None:
    """Retrieve the unwrapped vault key for an active session, or None if locked/missing."""
    if not session_id:
        return None
    with _KEY_STORE_LOCK:
        return _VAULT_KEY_STORE.get(session_id)


def discard_key(session_id: str | None) -> None:
    """Remove and discard the unwrapped vault key for a session."""
    if not session_id:
        return
    with _KEY_STORE_LOCK:
        _VAULT_KEY_STORE.pop(session_id, None)


def store_pending_key(session_id: str, vault_key: bytes) -> None:
    """Temporarily hold an unwrapped vault key during the 2FA verification step."""
    if not session_id:
        raise ValueError("session_id is required.")
    with _KEY_STORE_LOCK:
        _PENDING_KEY_STORE[session_id] = vault_key


def pop_pending_key(session_id: str | None) -> bytes | None:
    """Retrieve and remove a pending vault key after 2FA succeeds."""
    if not session_id:
        return None
    with _KEY_STORE_LOCK:
        return _PENDING_KEY_STORE.pop(session_id, None)


def get_pending_key(session_id: str | None) -> bytes | None:
    """Peek at a pending vault key without removing it."""
    if not session_id:
        return None
    with _KEY_STORE_LOCK:
        return _PENDING_KEY_STORE.get(session_id)


def discard_pending_key(session_id: str | None) -> None:
    """Discard a pending vault key."""
    if not session_id:
        return
    with _KEY_STORE_LOCK:
        _PENDING_KEY_STORE.pop(session_id, None)


def clear_all_keys() -> None:
    """Clear all in-memory keys (intended for test cleanup)."""
    with _KEY_STORE_LOCK:
        _VAULT_KEY_STORE.clear()
        _PENDING_KEY_STORE.clear()
