from __future__ import annotations

from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, session, url_for

from app import unlocked_required
from app.models.backup import list_backups_for_user
from app.models.credential import (
    create_credential,
    delete_credential,
    get_credential_for_user,
    list_credentials_for_user,
    update_credential,
)
from app.models.user import get_vault_key_row
from app.services.encryption_service import (
    decrypt_record,
    encrypt_record,
    get_key,
)
from app.services.password_service import generate_password

vault_bp = Blueprint("vault", __name__)

MAX_NAME_LEN = 100
MAX_USERNAME_LEN = 254
MAX_PASSWORD_LEN = 128


def _validate_credential_fields(name: str, username: str, password: str) -> str | None:
    if not name or len(name) > MAX_NAME_LEN:
        return f"Credential name must be between 1 and {MAX_NAME_LEN} characters."
    if not username or len(username) > MAX_USERNAME_LEN:
        return f"Username must be between 1 and {MAX_USERNAME_LEN} characters."
    if not password or len(password) > MAX_PASSWORD_LEN:
        return f"Password must be between 1 and {MAX_PASSWORD_LEN} characters."
    return None


@vault_bp.route("/dashboard")
@unlocked_required
def dashboard():
    user_id = g.current_user["user_id"]
    credentials = list_credentials_for_user(user_id)
    backups = list_backups_for_user(user_id)
    return render_template(
        "dashboard.html",
        user=g.current_user,
        credential_count=len(credentials),
        backup_count=len(backups),
        backups=backups,
    )


@vault_bp.route("/vault")
@unlocked_required
def vault_view():
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))
    rows = list_credentials_for_user(user_id)

    items = []
    for row in rows:
        record = decrypt_record(row["encrypted_record"], row["nonce"], vault_key)
        items.append(
            {
                "credential_id": row["credential_id"],
                "name": record["name"],
                "username": record["username"],
                "password_masked": "••••••••••••",
                "updated_at": row["updated_at"],
            }
        )

    return render_template("vault.html", user=g.current_user, credentials=items)


@vault_bp.route("/vault/credentials", methods=["POST"])
@unlocked_required
def create():
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))

    name = (request.form.get("name") or "").strip()
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    err = _validate_credential_fields(name, username, password)
    if err:
        flash(err, "danger")
        return redirect(url_for("vault.vault_view")), 400

    vk_row = get_vault_key_row(user_id)
    encrypted_record, nonce = encrypt_record(
        {"name": name, "username": username, "password": password},
        vault_key,
    )
    create_credential(user_id, vk_row["key_id"], encrypted_record, nonce)
    flash("Credential saved securely.", "success")
    return redirect(url_for("vault.vault_view"))


@vault_bp.route("/vault/credentials/<int:credential_id>/edit", methods=["POST"])
@unlocked_required
def edit(credential_id: int):
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))

    existing = get_credential_for_user(credential_id, user_id)
    if existing is None:
        flash("Credential not found.", "danger")
        return redirect(url_for("vault.vault_view")), 404

    name = (request.form.get("name") or "").strip()
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    err = _validate_credential_fields(name, username, password)
    if err:
        flash(err, "danger")
        return redirect(url_for("vault.vault_view")), 400

    encrypted_record, nonce = encrypt_record(
        {"name": name, "username": username, "password": password},
        vault_key,
    )
    update_credential(credential_id, user_id, encrypted_record, nonce)
    flash("Credential updated.", "success")
    return redirect(url_for("vault.vault_view"))


@vault_bp.route("/vault/credentials/<int:credential_id>/delete", methods=["POST"])
@unlocked_required
def delete(credential_id: int):
    user_id = g.current_user["user_id"]
    deleted = delete_credential(credential_id, user_id)
    if not deleted:
        flash("Credential not found.", "danger")
        return redirect(url_for("vault.vault_view")), 404

    flash("Credential deleted.", "info")
    return redirect(url_for("vault.vault_view"))


@vault_bp.route("/vault/credentials/<int:credential_id>/reveal", methods=["GET"])
@unlocked_required
def reveal(credential_id: int):
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))

    row = get_credential_for_user(credential_id, user_id)
    if row is None:
        return jsonify({"error": "Credential not found."}), 404

    record = decrypt_record(row["encrypted_record"], row["nonce"], vault_key)
    return jsonify({"password": record["password"]})


@vault_bp.route("/vault/generate-password", methods=["POST"])
@unlocked_required
def generate_pw():
    data = request.get_json(silent=True) or request.form
    try:
        length = int(data.get("length", 16))
        use_upper = str(data.get("use_upper", "true")).lower() in ("true", "1", "on", "yes")
        use_lower = str(data.get("use_lower", "true")).lower() in ("true", "1", "on", "yes")
        use_digits = str(data.get("use_digits", "true")).lower() in ("true", "1", "on", "yes")
        use_special = str(data.get("use_special", "true")).lower() in ("true", "1", "on", "yes")
        pw = generate_password(
            length=length,
            use_upper=use_upper,
            use_lower=use_lower,
            use_digits=use_digits,
            use_special=use_special,
        )
        return jsonify({"password": pw})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
