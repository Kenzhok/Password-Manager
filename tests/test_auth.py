from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

import pyotp
import pytest

from app import create_app
from app.models.user import get_session_record, get_totp_record, get_user_by_username
from app.services.encryption_service import clear_all_keys, get_key
from config import TestingConfig
from database.db import get_connection


@pytest.fixture()
def app_ctx(tmp_path):
    db_file = tmp_path / "test_auth.db"

    class LocalTestConfig(TestingConfig):
        DATABASE_PATH = str(db_file)

    app = create_app(LocalTestConfig, init_database=True)
    clear_all_keys()
    yield app
    clear_all_keys()


@pytest.fixture()
def client(app_ctx):
    return app_ctx.test_client()


def _extract_totp_secret(html: str) -> str:
    match = re.search(r'<div class="code-box">([A-Z2-7]+)</div>', html)
    assert match is not None, "Could not find TOTP secret in setup page"
    return match.group(1)


def _extract_recovery_codes(html: str) -> list[str]:
    return re.findall(r'<div class="code-box">([A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4})</div>', html)


def _register_and_activate_user(client, username="alice", password="StrongMasterPassword!123"):
    resp = client.post(
        "/register",
        data={
            "username": username,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    secret = _extract_totp_secret(resp.get_data(as_text=True))

    # Vault must still be locked before TOTP activation
    vault_resp = client.get("/vault", follow_redirects=False)
    assert vault_resp.status_code == 302

    code = pyotp.TOTP(secret).now()
    activate_resp = client.post(
        "/totp/setup",
        data={"totp_code": code},
        follow_redirects=True,
    )
    assert activate_resp.status_code == 200
    codes = _extract_recovery_codes(activate_resp.get_data(as_text=True))
    assert len(codes) == 10
    return secret, codes


def test_registration_validation(client):
    # Too short password (< 12)
    r1 = client.post(
        "/register",
        data={"username": "bob", "password": "Short1!", "confirm_password": "Short1!"},
    )
    assert r1.status_code == 400

    # Password mismatch
    r2 = client.post(
        "/register",
        data={
            "username": "bob",
            "password": "ValidPassword123!",
            "confirm_password": "DifferentPassword123!",
        },
    )
    assert r2.status_code == 400

    # Valid registration + duplicate rejection
    _register_and_activate_user(client, username="bob", password="ValidPassword123!")
    r3 = client.post(
        "/register",
        data={
            "username": "bob",
            "password": "ValidPassword123!",
            "confirm_password": "ValidPassword123!",
        },
    )
    assert r3.status_code == 409


def test_login_lockout_after_five_failures(client):
    _register_and_activate_user(client, username="carol", password="CarolMasterPassword!99")
    client.post("/logout")

    for _ in range(5):
        resp = client.post(
            "/login",
            data={"username": "carol", "password": "WrongPassword!99"},
        )
        assert resp.status_code == 401

    # 6th attempt even with correct password is locked out
    locked_resp = client.post(
        "/login",
        data={"username": "carol", "password": "CarolMasterPassword!99"},
    )
    assert locked_resp.status_code == 423


def test_totp_replay_rejection_and_manual_lock(app_ctx, client):
    secret, _ = _register_and_activate_user(client, username="dave", password="DaveMasterPassword!99")

    # Logout and log back in
    client.post("/logout")
    login_resp = client.post(
        "/login",
        data={"username": "dave", "password": "DaveMasterPassword!99"},
        follow_redirects=True,
    )
    assert login_resp.status_code == 200

    # Replay of the same TOTP code used at activation must fail
    current_code = pyotp.TOTP(secret).now()
    replay_resp = client.post("/totp/verify", data={"totp_code": current_code})
    assert replay_resp.status_code == 401

    # Next time-step code succeeds
    next_code = pyotp.TOTP(secret).at(int(time.time()) + 30)
    ok_resp = client.post("/totp/verify", data={"totp_code": next_code}, follow_redirects=False)
    assert ok_resp.status_code == 302
    assert "/vault" in ok_resp.location

    # Verify in-memory key exists, then manual lock discards it
    with client.session_transaction() as sess:
        sid = sess["sid"]
    assert get_key(sid) is not None

    client.post("/lock")
    assert get_key(sid) is None
    with app_ctx.app_context():
        conn = get_connection(app_ctx.config["DATABASE_PATH"])
        row = get_session_record(sid, conn)
        assert row["vault_unlocked"] == 0
        conn.close()


def test_recovery_code_single_use_and_forced_resetup(client):
    _secret, codes = _register_and_activate_user(
        client, username="eve", password="EveMasterPassword!99"
    )
    client.post("/logout")

    # Login with password -> go to recovery
    client.post("/login", data={"username": "eve", "password": "EveMasterPassword!99"})
    rec_resp = client.post("/recovery", data={"recovery_code": codes[0]}, follow_redirects=False)
    assert rec_resp.status_code == 302
    assert "/totp/setup" in rec_resp.location

    # Vault must remain locked until new 2FA is activated
    assert client.get("/vault", follow_redirects=False).status_code == 302

    # Complete forced 2FA re-setup
    setup_page = client.get("/totp/setup")
    new_secret = _extract_totp_secret(setup_page.get_data(as_text=True))
    new_code = pyotp.TOTP(new_secret).now()
    done_resp = client.post("/totp/setup", data={"totp_code": new_code}, follow_redirects=True)
    assert done_resp.status_code == 200

    # Vault is now unlocked
    assert client.get("/vault").status_code == 200

    # Old recovery code cannot be reused
    client.post("/logout")
    client.post("/login", data={"username": "eve", "password": "EveMasterPassword!99"})
    reuse_resp = client.post("/recovery", data={"recovery_code": codes[0]})
    assert reuse_resp.status_code == 401


def test_server_side_inactivity_timeout(app_ctx, client):
    _register_and_activate_user(client, username="frank", password="FrankMasterPassword!99")
    assert client.get("/vault").status_code == 200

    with client.session_transaction() as sess:
        sid = sess["sid"]
    assert get_key(sid) is not None

    # Simulate 6 minutes of inactivity in SQLite (default timeout is 5 min)
    stale_ts = (datetime.now(timezone.utc) - timedelta(minutes=6)).strftime("%Y-%m-%d %H:%M:%S")
    with app_ctx.app_context():
        conn = get_connection(app_ctx.config["DATABASE_PATH"])
        conn.execute(
            "UPDATE Sessions SET last_activity_at = ? WHERE session_id = ?",
            (stale_ts, sid),
        )
        conn.commit()
        conn.close()

    resp = client.get("/vault", follow_redirects=False)
    assert resp.status_code == 302
    assert get_key(sid) is None
