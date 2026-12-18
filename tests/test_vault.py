from __future__ import annotations

import json
import re
from unittest.mock import MagicMock

import pyotp
import pytest
import requests

from app import create_app
from app.models.backup import list_backups_for_user
from app.models.credential import list_credentials_for_user
from app.models.user import get_user_by_username
from app.services.cloud_service import CloudBackupError, validate_backup_filename
from app.services.encryption_service import clear_all_keys
from config import TestingConfig
from database.db import get_connection


@pytest.fixture()
def app_ctx(tmp_path):
    db_file = tmp_path / "test_vault.db"

    class LocalTestConfig(TestingConfig):
        DATABASE_PATH = str(db_file)
        NEXTCLOUD_URL = "https://cloud.example.com/remote.php/dav/files/svc"
        NEXTCLOUD_USER = "svc"
        NEXTCLOUD_APP_PASSWORD = "app-password"
        NEXTCLOUD_VERIFY_TLS = True

    app = create_app(LocalTestConfig, init_database=True)
    clear_all_keys()
    yield app
    clear_all_keys()


def _create_unlocked_client(app_ctx, username: str, password: str):
    client = app_ctx.test_client()
    resp = client.post(
        "/register",
        data={"username": username, "password": password, "confirm_password": password},
        follow_redirects=True,
    )
    match = re.search(r'<div class="code-box">([A-Z2-7]+)</div>', resp.get_data(as_text=True))
    assert match is not None
    code = pyotp.TOTP(match.group(1)).now()
    client.post("/totp/setup", data={"totp_code": code}, follow_redirects=True)
    return client


def test_owner_scoped_crud_and_cross_user_isolation(app_ctx):
    client_a = _create_unlocked_client(app_ctx, "user_a", "UserAMasterPass!123")
    client_b = _create_unlocked_client(app_ctx, "user_b", "UserBMasterPass!123")

    # User A creates credential
    r = client_a.post(
        "/vault/credentials",
        data={"name": "Bank", "username": "alice", "password": "MySecretBankPassword!"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "Bank" in body
    assert "MySecretBankPassword!" not in body  # Masked by default

    with app_ctx.app_context():
        conn = get_connection(app_ctx.config["DATABASE_PATH"])
        user_a = get_user_by_username("user_a", conn)
        creds = list_credentials_for_user(user_a["user_id"], conn)
        assert len(creds) == 1
        cred_id = creds[0]["credential_id"]
        nonce_before = creds[0]["nonce"]
        conn.close()

    # User A can reveal
    rev_a = client_a.get(f"/vault/credentials/{cred_id}/reveal")
    assert rev_a.status_code == 200
    assert rev_a.get_json()["password"] == "MySecretBankPassword!"

    # User A edits -> nonce must change
    edit_a = client_a.post(
        f"/vault/credentials/{cred_id}/edit",
        data={"name": "Bank", "username": "alice", "password": "UpdatedBankPassword!"},
    )
    assert edit_a.status_code == 302
    with app_ctx.app_context():
        conn = get_connection(app_ctx.config["DATABASE_PATH"])
        creds = list_credentials_for_user(user_a["user_id"], conn)
        assert creds[0]["nonce"] != nonce_before
        conn.close()

    # User B cannot reveal, edit, or delete User A's credential
    assert client_b.get(f"/vault/credentials/{cred_id}/reveal").status_code == 404
    assert (
        client_b.post(
            f"/vault/credentials/{cred_id}/edit",
            data={"name": "Hack", "username": "b", "password": "p"},
        ).status_code
        == 404
    )
    assert client_b.post(f"/vault/credentials/{cred_id}/delete").status_code == 404

    # User A deletes
    assert client_a.post(f"/vault/credentials/{cred_id}/delete").status_code == 302


def test_credential_field_length_validation(app_ctx):
    client = _create_unlocked_client(app_ctx, "validator", "ValidatorMasterPass!123")

    assert (
        client.post(
            "/vault/credentials",
            data={"name": "x" * 101, "username": "u", "password": "p"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/vault/credentials",
            data={"name": "n", "username": "u" * 255, "password": "p"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/vault/credentials",
            data={"name": "n", "username": "u", "password": "p" * 129},
        ).status_code
        == 400
    )


def test_path_traversal_filename_rejected():
    with pytest.raises(CloudBackupError):
        validate_backup_filename("../secret.vault")
    with pytest.raises(CloudBackupError):
        validate_backup_filename("vault_backup_20260101T000000Z.vault/../../x")
    assert validate_backup_filename("vault_backup_20261218T120000Z.vault")


def test_cloud_backup_and_restore_flows(app_ctx, monkeypatch):
    master_pw = "CloudUserMasterPass!123"
    client = _create_unlocked_client(app_ctx, "clouduser", master_pw)

    client.post(
        "/vault/credentials",
        data={"name": "Email", "username": "c@example.com", "password": "EmailSecret!1"},
    )

    remote_storage: dict[str, bytes] = {}

    def fake_request(method, url, **_kwargs):
        assert method == "MKCOL"
        resp = MagicMock()
        resp.status_code = 201
        return resp

    def fake_put(url, data=None, **_kwargs):
        remote_storage[url] = data
        resp = MagicMock()
        resp.status_code = 201
        return resp

    def fake_get(url, **_kwargs):
        resp = MagicMock()
        if url in remote_storage:
            resp.status_code = 200
            resp.content = remote_storage[url]
        else:
            resp.status_code = 404
        return resp

    monkeypatch.setattr(requests, "request", fake_request)
    monkeypatch.setattr(requests, "put", fake_put)
    monkeypatch.setattr(requests, "get", fake_get)

    # Create backup
    b_resp = client.post("/backups/create")
    assert b_resp.status_code == 302
    assert len(remote_storage) == 1

    backup_url, original_bundle = next(iter(remote_storage.items()))
    bundle_json = json.loads(original_bundle.decode("utf-8"))
    assert "EmailSecret!1" not in original_bundle.decode("utf-8")
    assert bundle_json["format_version"] == 1

    with app_ctx.app_context():
        conn = get_connection(app_ctx.config["DATABASE_PATH"])
        user = get_user_by_username("clouduser", conn)
        backups = list_backups_for_user(user["user_id"], conn)
        assert len(backups) == 1
        backup_id = backups[0]["backup_id"]
        creds = list_credentials_for_user(user["user_id"], conn)
        cred_id = creds[0]["credential_id"]
        conn.close()

    # Delete local credential, then verify wrong backup password fails without changing vault
    client.post(f"/vault/credentials/{cred_id}/delete")
    bad_pw_resp = client.post(
        f"/backups/{backup_id}/restore",
        data={"confirm_restore": "RESTORE", "backup_master_password": "WrongMasterPassword!"},
    )
    assert bad_pw_resp.status_code == 400

    # Tampered SHA-256 checksum rejected
    corrupted = dict(bundle_json)
    corrupted["checksum_sha256"] = "0" * 64
    remote_storage[backup_url] = json.dumps(corrupted).encode("utf-8")
    assert (
        client.post(
            f"/backups/{backup_id}/restore",
            data={"confirm_restore": "RESTORE", "backup_master_password": master_pw},
        ).status_code
        == 400
    )

    # Tampered GCM tag (recomputed checksum, invalid ciphertext) rejected
    tampered_gcm = dict(bundle_json)
    tampered_gcm["credentials"] = [
        {
            "encrypted_record": bundle_json["credentials"][0]["encrypted_record"][:-4] + "AAAA",
            "nonce": bundle_json["credentials"][0]["nonce"],
        }
    ]
    from app.services.cloud_service import _compute_payload_checksum

    payload_only = {k: tampered_gcm[k] for k in tampered_gcm if k != "checksum_sha256"}
    tampered_gcm["checksum_sha256"] = _compute_payload_checksum(payload_only)
    remote_storage[backup_url] = json.dumps(tampered_gcm).encode("utf-8")
    assert (
        client.post(
            f"/backups/{backup_id}/restore",
            data={"confirm_restore": "RESTORE", "backup_master_password": master_pw},
        ).status_code
        == 400
    )

    # Valid restore succeeds and restores deleted credential
    remote_storage[backup_url] = original_bundle
    ok_restore = client.post(
        f"/backups/{backup_id}/restore",
        data={"confirm_restore": "RESTORE", "backup_master_password": master_pw},
        follow_redirects=True,
    )
    assert ok_restore.status_code == 200
    assert "Email" in ok_restore.get_data(as_text=True)

    # Unreachable Nextcloud leaves local vault intact
    def fail_get(_url, **_kwargs):
        raise requests.ConnectionError("Nextcloud offline")

    monkeypatch.setattr(requests, "get", fail_get)
    offline_resp = client.post(
        f"/backups/{backup_id}/restore",
        data={"confirm_restore": "RESTORE", "backup_master_password": master_pw},
    )
    assert offline_resp.status_code == 400
    assert "Email" in client.get("/vault").get_data(as_text=True)
