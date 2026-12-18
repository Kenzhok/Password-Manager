from __future__ import annotations

import secrets

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from app.models.user import (
    activate_totp,
    create_session_record,
    delete_session_record,
    get_totp_record,
    is_user_locked_out,
    record_failed_attempt,
    replace_recovery_codes,
    reset_failed_attempts,
    update_totp_last_used_step,
    upsert_totp_secret,
)
from app.services.encryption_service import (
    discard_pending_key,
    get_pending_key,
    pop_pending_key,
    store_key,
)
from app.services.totp_service import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_qr_base64,
    generate_recovery_codes,
    generate_totp_secret,
    verify_totp_code,
)

totp_bp = Blueprint("totp", __name__, url_prefix="/totp")


@totp_bp.route("/setup", methods=["GET", "POST"])
def setup():
    sid = session.get("sid")
    user = g.get("current_user")
    pending_key = get_pending_key(sid)

    if user is None or pending_key is None:
        flash("Please log in to set up 2FA.", "warning")
        return redirect(url_for("auth.login"))

    if is_user_locked_out(user):
        discard_pending_key(sid)
        delete_session_record(sid)
        session.clear()
        flash("Account temporarily locked due to too many failed attempts.", "danger")
        return redirect(url_for("auth.login")), 423

    totp_row = get_totp_record(user["user_id"])
    if totp_row is not None and totp_row["is_active"]:
        return redirect(url_for("totp.verify"))

    if totp_row is None:
        secret = generate_totp_secret()
        enc_secret, nonce = encrypt_totp_secret(secret, pending_key)
        upsert_totp_secret(user["user_id"], enc_secret, nonce, is_active=False)
    else:
        secret = decrypt_totp_secret(
            totp_row["secret_encrypted"], totp_row["secret_nonce"], pending_key
        )

    qr_b64 = generate_qr_base64(secret, user["username"])

    if request.method == "GET":
        return render_template(
            "register.html",
            mode="totp_setup",
            qr_b64=qr_b64,
            totp_secret=secret,
        )

    code = request.form.get("totp_code") or ""
    ok, matched_step = verify_totp_code(secret, code, last_used_step=None)
    if not ok or matched_step is None:
        record_failed_attempt(user["user_id"])
        flash("Invalid verification code. Please try again.", "danger")
        return (
            render_template(
                "register.html",
                mode="totp_setup",
                qr_b64=qr_b64,
                totp_secret=secret,
            ),
            401,
        )

    reset_failed_attempts(user["user_id"])
    activate_totp(user["user_id"], matched_step)

    plaintext_codes, hashed_codes = generate_recovery_codes()
    replace_recovery_codes(user["user_id"], hashed_codes)

    # Rotate session_id and promote pending key to active unlocked vault key
    vault_key = pop_pending_key(sid)
    delete_session_record(sid)
    new_sid = secrets.token_urlsafe(32)
    create_session_record(new_sid, user["user_id"], vault_unlocked=True)
    if vault_key is not None:
        store_key(new_sid, vault_key)
    session.clear()
    session["sid"] = new_sid

    return render_template(
        "register.html",
        mode="recovery_codes",
        recovery_codes=plaintext_codes,
    )


@totp_bp.route("/verify", methods=["GET", "POST"])
def verify():
    sid = session.get("sid")
    user = g.get("current_user")
    pending_key = get_pending_key(sid)

    if user is None or pending_key is None:
        flash("Please log in first.", "warning")
        return redirect(url_for("auth.login"))

    if is_user_locked_out(user):
        discard_pending_key(sid)
        delete_session_record(sid)
        session.clear()
        flash("Invalid credentials or account temporarily locked.", "danger")
        return redirect(url_for("auth.login")), 423

    totp_row = get_totp_record(user["user_id"])
    if totp_row is None or not totp_row["is_active"]:
        return redirect(url_for("totp.setup"))

    if request.method == "GET":
        return render_template("login.html", mode="totp_verify")

    secret = decrypt_totp_secret(
        totp_row["secret_encrypted"], totp_row["secret_nonce"], pending_key
    )
    code = request.form.get("totp_code") or ""
    ok, matched_step = verify_totp_code(
        secret, code, last_used_step=totp_row["last_used_step"]
    )
    if not ok or matched_step is None:
        record_failed_attempt(user["user_id"])
        flash("Invalid authentication code.", "danger")
        return render_template("login.html", mode="totp_verify"), 401

    reset_failed_attempts(user["user_id"])
    update_totp_last_used_step(user["user_id"], matched_step)

    # Rotate session_id and unlock vault
    vault_key = pop_pending_key(sid)
    delete_session_record(sid)
    new_sid = secrets.token_urlsafe(32)
    create_session_record(new_sid, user["user_id"], vault_unlocked=True)
    if vault_key is not None:
        store_key(new_sid, vault_key)
    session.clear()
    session["sid"] = new_sid

    return redirect(url_for("vault.vault_view"))
