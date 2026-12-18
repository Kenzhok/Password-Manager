from __future__ import annotations

from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, session, url_for

from app import unlocked_required
from app.models.backup import (
    create_backup_record,
    create_cloud_storage_for_user,
    get_backup_for_user,
    get_cloud_storage_for_user,
    list_backups_for_user,
)
from app.models.credential import (
    list_credentials_for_user,
    replace_all_credentials_in_tx,
)
from app.models.user import get_vault_key_row
from app.services.cloud_service import (
    BACKUP_FORMAT_VERSION,
    CloudBackupError,
    build_vault_bundle,
    download_backup,
    ensure_user_folder,
    generate_backup_filename,
    parse_and_decrypt_bundle,
    upload_backup,
    validate_backup_filename,
)
from app.services.encryption_service import get_key
from database.db import transaction

backup_bp = Blueprint("backup", __name__, url_prefix="/backups")


@backup_bp.route("", methods=["GET"])
@unlocked_required
def list_backups():
    user_id = g.current_user["user_id"]
    backups = list_backups_for_user(user_id)
    if request.accept_mimetypes.best == "application/json":
        return jsonify(
            {
                "backups": [
                    {
                        "backup_id": b["backup_id"],
                        "file_name": b["file_name"],
                        "size_bytes": b["size_bytes"],
                        "created_at": str(b["created_at"]),
                    }
                    for b in backups
                ]
            }
        )
    credentials = list_credentials_for_user(user_id)
    return render_template(
        "dashboard.html",
        user=g.current_user,
        credential_count=len(credentials),
        backup_count=len(backups),
        backups=backups,
    )


@backup_bp.route("/create", methods=["POST"])
@unlocked_required
def create_backup():
    user_id = g.current_user["user_id"]
    vk_row = get_vault_key_row(user_id)
    if vk_row is None:
        flash("Vault key metadata missing.", "danger")
        return redirect(url_for("vault.dashboard")), 500

    credential_rows = list_credentials_for_user(user_id)
    bundle_bytes, checksum = build_vault_bundle(dict(vk_row), [dict(r) for r in credential_rows])
    filename = generate_backup_filename()

    try:
        storage_row = get_cloud_storage_for_user(user_id)
        existing_folder = storage_row["folder_path"] if storage_row else None
        folder_path = ensure_user_folder(existing_folder)

        if storage_row is None:
            storage_id = create_cloud_storage_for_user(user_id, folder_path)
        else:
            storage_id = int(storage_row["storage_id"])

        remote_path = upload_backup(folder_path, filename, bundle_bytes)
        create_backup_record(
            user_id=user_id,
            storage_id=storage_id,
            remote_path=remote_path,
            file_name=filename,
            format_version=BACKUP_FORMAT_VERSION,
            checksum_sha256=checksum,
            size_bytes=len(bundle_bytes),
        )
    except CloudBackupError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("vault.dashboard")), 502

    flash(f"Cloud backup created: {filename}", "success")
    return redirect(url_for("vault.dashboard"))


@backup_bp.route("/<int:backup_id>/restore", methods=["POST"])
@unlocked_required
def restore_backup(backup_id: int):
    user_id = g.current_user["user_id"]
    current_vault_key = get_key(session.get("sid"))

    confirm = request.form.get("confirm_restore") or ""
    backup_master_password = request.form.get("backup_master_password") or ""

    if confirm.lower() not in ("yes", "true", "on", "1", "restore"):
        flash("Please confirm that you want to overwrite your current vault.", "danger")
        return redirect(url_for("vault.dashboard")), 400

    if not backup_master_password:
        flash("Master password for the backup is required.", "danger")
        return redirect(url_for("vault.dashboard")), 400

    backup_row = get_backup_for_user(backup_id, user_id)
    if backup_row is None:
        flash("Backup not found.", "danger")
        return redirect(url_for("vault.dashboard")), 404

    vk_row = get_vault_key_row(user_id)
    if vk_row is None:
        flash("Vault key metadata missing.", "danger")
        return redirect(url_for("vault.dashboard")), 500

    try:
        filename = validate_backup_filename(backup_row["file_name"])
        bundle_bytes = download_backup(backup_row["folder_path"], filename)
        reencrypted_records = parse_and_decrypt_bundle(
            bundle_bytes=bundle_bytes,
            backup_master_password=backup_master_password,
            current_vault_key=current_vault_key,
        )
    except CloudBackupError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("vault.dashboard")), 400

    with transaction() as db:
        replace_all_credentials_in_tx(
            conn=db,
            user_id=user_id,
            key_id=int(vk_row["key_id"]),
            records=reencrypted_records,
        )

    flash("Vault restored successfully from cloud backup.", "success")
    return redirect(url_for("vault.vault_view"))
