from __future__ import annotations

import secrets

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from app.models.user import (
    create_session_record,
    deactivate_totp,
    delete_session_record,
    get_unused_recovery_codes,
    is_user_locked_out,
    mark_recovery_code_used,
    record_failed_attempt,
    reset_failed_attempts,
    upsert_totp_secret,
)
from app.services.encryption_service import (
    discard_pending_key,
    get_pending_key,
    pop_pending_key,
    store_pending_key,
)
from app.services.totp_service import (
    encrypt_totp_secret,
    generate_totp_secret,
    verify_recovery_code,
)

recovery_bp = Blueprint("recovery", __name__, url_prefix="/recovery")


@recovery_bp.route("", methods=["GET", "POST"])
def verify_recovery():
    sid = session.get("sid")
    user = g.get("current_user")
    pending_key = get_pending_key(sid)

    if user is None or pending_key is None:
        flash("Please log in with your master password first.", "warning")
        return redirect(url_for("auth.login"))

    if is_user_locked_out(user):
        discard_pending_key(sid)
        delete_session_record(sid)
        session.clear()
        flash("Invalid credentials or account temporarily locked.", "danger")
        return redirect(url_for("auth.login")), 423

    if request.method == "GET":
        return render_template("login.html", mode="recovery_verify")

    submitted_code = request.form.get("recovery_code") or ""
    unused_codes = get_unused_recovery_codes(user["user_id"])

    matched_code_id: int | None = None
    for row in unused_codes:
        if verify_recovery_code(submitted_code, row["code_hash"]):
            matched_code_id = int(row["code_id"])
            break

    if matched_code_id is None:
        record_failed_attempt(user["user_id"])
        flash("Invalid recovery code.", "danger")
        return render_template("login.html", mode="recovery_verify"), 401

    reset_failed_attempts(user["user_id"])
    mark_recovery_code_used(matched_code_id)

    # Force immediate 2FA re-setup: deactivate old TOTP, issue fresh secret, keep vault_unlocked=0
    deactivate_totp(user["user_id"])
    vault_key = pop_pending_key(sid)
    if vault_key is None:
        flash("Session error. Please log in again.", "danger")
        return redirect(url_for("auth.login"))

    new_secret = generate_totp_secret()
    enc_secret, nonce = encrypt_totp_secret(new_secret, vault_key)
    upsert_totp_secret(user["user_id"], enc_secret, nonce, is_active=False)

    # Rotate session_id
    delete_session_record(sid)
    new_sid = secrets.token_urlsafe(32)
    create_session_record(new_sid, user["user_id"], vault_unlocked=False)
    store_pending_key(new_sid, vault_key)
    session.clear()
    session["sid"] = new_sid

    flash("Recovery code accepted. You must set up a new 2FA authenticator now.", "info")
    return redirect(url_for("totp.setup"))
