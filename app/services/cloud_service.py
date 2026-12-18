from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Any

import requests
from cryptography.exceptions import InvalidTag
from flask import current_app

from app.services.encryption_service import (
    decrypt_record,
    derive_kek,
    encrypt_record,
    unwrap_vault_key,
)

BACKUP_FORMAT_VERSION = 1
BACKUP_FILENAME_PATTERN = re.compile(r"^vault_backup_\d{8}T\d{6}Z\.vault$")


class CloudBackupError(Exception):
    """Safe, user-facing error raised when cloud backup or restore fails."""


def validate_backup_filename(filename: str) -> str:
    """Validate backup filename strictly to prevent path traversal."""
    if not filename or not BACKUP_FILENAME_PATTERN.match(filename):
        raise CloudBackupError("Invalid backup filename.")
    return filename


def generate_backup_filename(now: datetime | None = None) -> str:
    """Generate a timestamped backup filename matching the strict regex."""
    ts = now or datetime.now(timezone.utc)
    return f"vault_backup_{ts.strftime('%Y%m%dT%H%M%SZ')}.vault"


def _get_webdav_config() -> tuple[str, tuple[str, str], bool]:
    """Read Nextcloud WebDAV credentials strictly from environment / app config."""
    url = (current_app.config.get("NEXTCLOUD_URL") or os.environ.get("NEXTCLOUD_URL", "")).rstrip("/")
    user = current_app.config.get("NEXTCLOUD_USER") or os.environ.get("NEXTCLOUD_USER", "")
    password = current_app.config.get("NEXTCLOUD_APP_PASSWORD") or os.environ.get(
        "NEXTCLOUD_APP_PASSWORD", ""
    )
    verify_tls = bool(current_app.config.get("NEXTCLOUD_VERIFY_TLS", True))

    if not url or not user or not password:
        raise CloudBackupError("Cloud backup service is not configured.")
    if verify_tls and not url.startswith("https://"):
        raise CloudBackupError("Cloud backup URL must use HTTPS.")
    return url, (user, password), verify_tls


def _compute_payload_checksum(payload: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over canonical JSON of the backup payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_vault_bundle(
    vault_key_row: dict[str, Any],
    credential_rows: list[dict[str, Any]],
) -> tuple[bytes, str]:
    """Build a versioned .vault JSON bundle with SHA-256 integrity checksum.

    Excludes plaintext credentials, master password, unwrapped vault key,
    TOTP secrets, and recovery codes.
    """
    kdf_params = (
        json.loads(vault_key_row["kdf_params"])
        if isinstance(vault_key_row["kdf_params"], str)
        else vault_key_row["kdf_params"]
    )
    payload: dict[str, Any] = {
        "format_version": BACKUP_FORMAT_VERSION,
        "kdf_salt": base64.b64encode(vault_key_row["kdf_salt"]).decode("ascii"),
        "kdf_params": kdf_params,
        "wrapped_vault_key": base64.b64encode(vault_key_row["wrapped_vault_key"]).decode("ascii"),
        "wrap_nonce": base64.b64encode(vault_key_row["wrap_nonce"]).decode("ascii"),
        "credentials": [
            {
                "encrypted_record": base64.b64encode(row["encrypted_record"]).decode("ascii"),
                "nonce": base64.b64encode(row["nonce"]).decode("ascii"),
            }
            for row in credential_rows
        ],
    }
    checksum = _compute_payload_checksum(payload)
    bundle = dict(payload)
    bundle["checksum_sha256"] = checksum
    bundle_bytes = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return bundle_bytes, checksum


def parse_and_decrypt_bundle(
    bundle_bytes: bytes,
    backup_master_password: str,
    current_vault_key: bytes,
) -> list[tuple[bytes, bytes]]:
    """Verify checksum, format version, and GCM tags, then re-encrypt under current_vault_key.

    Returns a list of (encrypted_record, nonce) tuples ready for atomic DB replacement.
    """
    try:
        bundle = json.loads(bundle_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CloudBackupError("Backup file is corrupted or unreadable.") from exc

    if not isinstance(bundle, dict):
        raise CloudBackupError("Invalid backup bundle structure.")

    if bundle.get("format_version") != BACKUP_FORMAT_VERSION:
        raise CloudBackupError("Unsupported backup format version.")

    expected_checksum = bundle.get("checksum_sha256")
    if not isinstance(expected_checksum, str) or not expected_checksum:
        raise CloudBackupError("Backup checksum is missing.")

    payload_keys = (
        "format_version",
        "kdf_salt",
        "kdf_params",
        "wrapped_vault_key",
        "wrap_nonce",
        "credentials",
    )
    if any(k not in bundle for k in payload_keys):
        raise CloudBackupError("Backup bundle is missing required fields.")

    payload = {k: bundle[k] for k in payload_keys}
    actual_checksum = _compute_payload_checksum(payload)
    if not secrets.compare_digest(actual_checksum, expected_checksum):
        raise CloudBackupError("Backup integrity check failed (checksum mismatch).")

    try:
        kdf_salt = base64.b64decode(bundle["kdf_salt"], validate=True)
        wrapped_vault_key = base64.b64decode(bundle["wrapped_vault_key"], validate=True)
        wrap_nonce = base64.b64decode(bundle["wrap_nonce"], validate=True)
    except Exception as exc:
        raise CloudBackupError("Backup key metadata is corrupted.") from exc

    try:
        backup_kek = derive_kek(backup_master_password, kdf_salt, bundle["kdf_params"])
        backup_vault_key = unwrap_vault_key(wrapped_vault_key, wrap_nonce, backup_kek)
    except (InvalidTag, ValueError) as exc:
        raise CloudBackupError(
            "Unable to decrypt backup with the provided master password."
        ) from exc

    reencrypted_records: list[tuple[bytes, bytes]] = []
    credentials_list = bundle.get("credentials")
    if not isinstance(credentials_list, list):
        raise CloudBackupError("Backup credentials list is invalid.")

    for item in credentials_list:
        if not isinstance(item, dict) or "encrypted_record" not in item or "nonce" not in item:
            raise CloudBackupError("Backup credential entry is malformed.")
        try:
            enc_rec = base64.b64decode(item["encrypted_record"], validate=True)
            nonce = base64.b64decode(item["nonce"], validate=True)
            plaintext_record = decrypt_record(enc_rec, nonce, backup_vault_key)
        except (InvalidTag, ValueError, KeyError, json.JSONDecodeError) as exc:
            raise CloudBackupError("Backup credential decryption failed (tampered data).") from exc

        new_enc, new_nonce = encrypt_record(plaintext_record, current_vault_key)
        reencrypted_records.append((new_enc, new_nonce))

    return reencrypted_records


def ensure_user_folder(existing_folder_path: str | None) -> str:
    """Ensure a per-user random hex folder exists on Nextcloud via WebDAV MKCOL."""
    base_url, auth, verify_tls = _get_webdav_config()
    folder_path = existing_folder_path or secrets.token_hex(16)
    if not re.fullmatch(r"[a-f0-9]{16,64}", folder_path):
        raise CloudBackupError("Invalid cloud folder identifier.")

    folder_url = f"{base_url}/{folder_path}"
    try:
        resp = requests.request("MKCOL", folder_url, auth=auth, verify=verify_tls, timeout=15)
    except requests.RequestException as exc:
        raise CloudBackupError("Cloud storage is currently unreachable.") from exc

    if resp.status_code not in (200, 201, 204, 405):
        raise CloudBackupError("Failed to prepare cloud backup folder.")
    return folder_path


def upload_backup(folder_path: str, filename: str, bundle_bytes: bytes) -> str:
    """Upload a .vault bundle to the user's Nextcloud WebDAV folder via PUT."""
    validate_backup_filename(filename)
    if not re.fullmatch(r"[a-f0-9]{16,64}", folder_path):
        raise CloudBackupError("Invalid cloud folder identifier.")

    base_url, auth, verify_tls = _get_webdav_config()
    remote_path = f"{folder_path}/{filename}"
    target_url = f"{base_url}/{remote_path}"

    try:
        resp = requests.put(
            target_url,
            data=bundle_bytes,
            auth=auth,
            verify=verify_tls,
            headers={"Content-Type": "application/octet-stream"},
            timeout=20,
        )
    except requests.RequestException as exc:
        raise CloudBackupError("Cloud storage is currently unreachable.") from exc

    if resp.status_code not in (200, 201, 204):
        raise CloudBackupError("Failed to upload backup to cloud storage.")
    return remote_path


def download_backup(folder_path: str, filename: str) -> bytes:
    """Download a .vault bundle from the user's own Nextcloud WebDAV folder."""
    validate_backup_filename(filename)
    if not re.fullmatch(r"[a-f0-9]{16,64}", folder_path):
        raise CloudBackupError("Invalid cloud folder identifier.")

    base_url, auth, verify_tls = _get_webdav_config()
    target_url = f"{base_url}/{folder_path}/{filename}"

    try:
        resp = requests.get(target_url, auth=auth, verify=verify_tls, timeout=20)
    except requests.RequestException as exc:
        raise CloudBackupError("Cloud storage is currently unreachable.") from exc

    if resp.status_code != 200:
        raise CloudBackupError("Failed to download backup from cloud storage.")
    return resp.content
