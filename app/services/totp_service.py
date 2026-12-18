from __future__ import annotations

import base64
import io
import secrets
import time

import pyotp
import qrcode

from app.services.encryption_service import (
    decrypt_bytes,
    encrypt_bytes,
    hash_password,
    verify_password,
)

TOTP_INTERVAL_SECONDS = 30
RECOVERY_CODE_COUNT = 10


def generate_totp_secret() -> str:
    """Generate a new Base32 TOTP secret."""
    return pyotp.random_base32()


def encrypt_totp_secret(secret: str, vault_key: bytes) -> tuple[bytes, bytes]:
    """Encrypt a TOTP secret using the user's vault key."""
    return encrypt_bytes(secret.encode("utf-8"), vault_key)


def decrypt_totp_secret(secret_encrypted: bytes, secret_nonce: bytes, vault_key: bytes) -> str:
    """Decrypt a TOTP secret using the user's vault key."""
    return decrypt_bytes(secret_encrypted, secret_nonce, vault_key).decode("utf-8")


def generate_qr_base64(
    secret: str,
    username: str,
    issuer: str = "Team15 Password Manager",
) -> str:
    """Generate a base64-encoded PNG QR code for authenticator app enrollment."""
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)
    qr = qrcode.QRCode(version=1, box_size=8, border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def verify_totp_code(
    secret: str,
    code: str,
    last_used_step: int | None = None,
    valid_window: int = 1,
    now: float | None = None,
) -> tuple[bool, int | None]:
    """Verify a 6-digit TOTP code and enforce replay protection via last_used_step.

    Returns (True, matched_step) if valid and not replayed, else (False, None).
    """
    cleaned = (code or "").strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False, None

    timestamp = time.time() if now is None else now
    current_step = int(timestamp // TOTP_INTERVAL_SECONDS)
    totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL_SECONDS)

    for offset in range(-valid_window, valid_window + 1):
        candidate_step = current_step + offset
        if candidate_step < 0:
            continue
        expected_code = totp.at(candidate_step * TOTP_INTERVAL_SECONDS)
        if secrets.compare_digest(cleaned, expected_code):
            if last_used_step is not None and candidate_step <= last_used_step:
                return False, None
            return True, candidate_step

    return False, None


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> tuple[list[str], list[str]]:
    """Generate single-use recovery codes and their Argon2id hashes.

    Returns (plaintext_codes, argon2id_hashes).
    """
    plaintext_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(6).upper()
        formatted = f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"
        plaintext_codes.append(formatted)
        hashed_codes.append(hash_password(formatted))
    return plaintext_codes, hashed_codes


def normalize_recovery_code(code: str) -> str:
    """Normalize user-entered recovery code (uppercase, dashed XXXX-XXXX-XXXX)."""
    stripped = (code or "").strip().upper().replace(" ", "")
    alnum = stripped.replace("-", "")
    if len(alnum) == 12:
        return f"{alnum[0:4]}-{alnum[4:8]}-{alnum[8:12]}"
    return stripped


def verify_recovery_code(code: str, code_hash: str) -> bool:
    """Verify a user-submitted recovery code against its stored Argon2id hash."""
    normalized = normalize_recovery_code(code)
    if not normalized:
        return False
    return verify_password(normalized, code_hash)
