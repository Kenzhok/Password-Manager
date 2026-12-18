from __future__ import annotations

import secrets

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from app import unlocked_required
from app.models.user import (
    create_session_record,
    create_user_with_vault_key,
    delete_session_record,
    get_totp_record,
    get_user_by_username,
    get_vault_key_row,
    is_user_locked_out,
    record_failed_attempt,
    reset_failed_attempts,
    set_session_unlocked,
    update_timeout_minutes,
    upsert_totp_secret,
)
from app.services.encryption_service import (
    derive_kek,
    discard_key,
    discard_pending_key,
    generate_kdf_salt,
    generate_vault_key,
    get_default_kdf_params_json,
    hash_password,
    store_pending_key,
    unwrap_vault_key,
    verify_password,
    wrap_vault_key,
)
from app.services.totp_service import encrypt_totp_secret, generate_totp_secret
from database.db import transaction

auth_bp = Blueprint("auth", __name__)

MIN_MASTER_PW_LEN = 12
MAX_MASTER_PW_LEN = 128


@auth_bp.route("/")
def index():
    if g.get("vault_unlocked"):
        return redirect(url_for("vault.vault_view"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", mode="register")

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    confirm_password = request.form.get("confirm_password") or ""

    if not username or len(username) < 3 or len(username) > 50:
        flash("Username must be between 3 and 50 characters.", "danger")
        return render_template("register.html", mode="register"), 400

    if len(password) < MIN_MASTER_PW_LEN or len(password) > MAX_MASTER_PW_LEN:
        flash(
            f"Master password must be between {MIN_MASTER_PW_LEN} and {MAX_MASTER_PW_LEN} characters.",
            "danger",
        )
        return render_template("register.html", mode="register"), 400

    if password != confirm_password:
        flash("Master passwords do not match.", "danger")
        return render_template("register.html", mode="register"), 400

    if get_user_by_username(username) is not None:
        flash("Registration failed. Please choose a different username.", "danger")
        return render_template("register.html", mode="register"), 409

    # Separate salts for password verification hash and KEK derivation
    password_hash = hash_password(password)
    kdf_salt = generate_kdf_salt()
    kdf_params = get_default_kdf_params_json()
    kek = derive_kek(password, kdf_salt, kdf_params)

    vault_key = generate_vault_key()
    wrapped_vault_key, wrap_nonce = wrap_vault_key(vault_key, kek)

    totp_secret = generate_totp_secret()
    secret_encrypted, secret_nonce = encrypt_totp_secret(totp_secret, vault_key)

    with transaction() as db:
        user_id = create_user_with_vault_key(
            username=username,
            password_hash=password_hash,
            wrapped_vault_key=wrapped_vault_key,
            wrap_nonce=wrap_nonce,
            kdf_salt=kdf_salt,
            kdf_params=kdf_params,
            db=db,
        )
        upsert_totp_secret(
            user_id=user_id,
            secret_encrypted=secret_encrypted,
            secret_nonce=secret_nonce,
            is_active=False,
            db=db,
        )

    old_sid = session.get("sid")
    if old_sid:
        discard_key(old_sid)
        discard_pending_key(old_sid)
        delete_session_record(old_sid)

    new_sid = secrets.token_urlsafe(32)
    create_session_record(new_sid, user_id, vault_unlocked=False)
    store_pending_key(new_sid, vault_key)
    session.clear()
    session["sid"] = new_sid

    return redirect(url_for("totp.setup"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", mode="login")

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    user = get_user_by_username(username)
    if user is None:
        flash("Invalid credentials or account temporarily locked.", "danger")
        return render_template("login.html", mode="login"), 401

    if is_user_locked_out(user):
        flash("Invalid credentials or account temporarily locked.", "danger")
        return render_template("login.html", mode="login"), 423

    if not verify_password(password, user["password_hash"]):
        record_failed_attempt(user["user_id"])
        flash("Invalid credentials or account temporarily locked.", "danger")
        return render_template("login.html", mode="login"), 401

    reset_failed_attempts(user["user_id"])

    vk_row = get_vault_key_row(user["user_id"])
    if vk_row is None:
        flash("Invalid credentials or account temporarily locked.", "danger")
        return render_template("login.html", mode="login"), 401

    kek = derive_kek(password, vk_row["kdf_salt"], vk_row["kdf_params"])
    vault_key = unwrap_vault_key(vk_row["wrapped_vault_key"], vk_row["wrap_nonce"], kek)

    old_sid = session.get("sid")
    if old_sid:
        discard_key(old_sid)
        discard_pending_key(old_sid)
        delete_session_record(old_sid)

    new_sid = secrets.token_urlsafe(32)
    create_session_record(new_sid, user["user_id"], vault_unlocked=False)
    store_pending_key(new_sid, vault_key)
    session.clear()
    session["sid"] = new_sid

    totp_row = get_totp_record(user["user_id"])
    if totp_row is None or not totp_row["is_active"]:
        if totp_row is None:
            secret = generate_totp_secret()
            enc_sec, sec_nonce = encrypt_totp_secret(secret, vault_key)
            upsert_totp_secret(user["user_id"], enc_sec, sec_nonce, is_active=False)
        return redirect(url_for("totp.setup"))

    return redirect(url_for("totp.verify"))


@auth_bp.route("/lock", methods=["POST"])
def lock_vault():
    sid = session.get("sid")
    if sid:
        discard_key(sid)
        discard_pending_key(sid)
        set_session_unlocked(sid, False)
    flash("Vault locked.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/logout", methods=["POST"])
def logout():
    sid = session.get("sid")
    if sid:
        discard_key(sid)
        discard_pending_key(sid)
        delete_session_record(sid)
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/settings/timeout", methods=["POST"])
@unlocked_required
def update_timeout():
    raw_minutes = request.form.get("timeout_minutes", "5")
    try:
        minutes = int(raw_minutes)
    except ValueError:
        flash("Timeout must be a number between 1 and 15 minutes.", "danger")
        return redirect(url_for("vault.dashboard")), 400

    if minutes < 1 or minutes > 15:
        flash("Timeout must be between 1 and 15 minutes.", "danger")
        return redirect(url_for("vault.dashboard")), 400

    update_timeout_minutes(g.current_user["user_id"], minutes)
    flash(f"Inactivity timeout updated to {minutes} minute(s).", "success")
    return redirect(url_for("vault.dashboard"))
