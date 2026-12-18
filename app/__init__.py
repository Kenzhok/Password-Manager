from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Callable

from flask import Flask, flash, g, jsonify, redirect, request, session, url_for
from flask_wtf.csrf import CSRFProtect

from app.models.user import (
    get_session_record,
    get_user_by_id,
    parse_utc_str,
    set_session_unlocked,
    touch_session_activity,
)
from app.services.encryption_service import discard_key, discard_pending_key, get_key
from config import Config
from database.db import close_db, init_db

csrf = CSRFProtect()


def unlocked_required(view: Callable) -> Callable:
    """Require an authenticated session with an unlocked vault and active in-memory key."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        sid = session.get("sid")
        if not g.get("current_user") or not g.get("vault_unlocked") or get_key(sid) is None:
            if request.accept_mimetypes.best == "application/json" or request.path.endswith("/reveal") or request.path.endswith("/generate-password"):
                return jsonify({"error": "Vault is locked. Please log in."}), 401
            flash("Your vault is locked. Please log in to continue.", "warning")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def create_app(config_class: type[Config] = Config, init_database: bool = True) -> Flask:
    """Application factory for Team15 Password Manager."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    csrf.init_app(app)
    app.teardown_appcontext(close_db)

    if init_database:
        with app.app_context():
            init_db(app.config["DATABASE_PATH"])

    @app.before_request
    def load_session_and_enforce_timeout():
        g.current_user = None
        g.session_row = None
        g.vault_unlocked = False

        if request.endpoint and request.endpoint.startswith("static"):
            return None

        sid = session.get("sid")
        if not sid:
            return None

        sess_row = get_session_record(sid)
        if sess_row is None:
            discard_key(sid)
            discard_pending_key(sid)
            session.clear()
            return None

        user = get_user_by_id(sess_row["user_id"])
        if user is None:
            discard_key(sid)
            discard_pending_key(sid)
            session.clear()
            return None

        if sess_row["vault_unlocked"]:
            last_activity = parse_utc_str(sess_row["last_activity_at"])
            timeout_minutes = int(user["timeout_minutes"] or 5)
            now = datetime.now(timezone.utc)
            expired = last_activity is None or (now - last_activity) > timedelta(
                minutes=timeout_minutes
            )
            if expired or get_key(sid) is None:
                discard_key(sid)
                set_session_unlocked(sid, False)
                g.current_user = user
                g.session_row = get_session_record(sid)
                g.vault_unlocked = False
                flash("Session locked due to inactivity.", "warning")
                return redirect(url_for("auth.login"))

            touch_session_activity(sid)
            g.vault_unlocked = True

        g.current_user = user
        g.session_row = sess_row
        return None

    @app.after_request
    def apply_security_headers(response):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:;"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    from app.routes.auth import auth_bp
    from app.routes.backup import backup_bp
    from app.routes.recovery import recovery_bp
    from app.routes.totp import totp_bp
    from app.routes.vault import vault_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(totp_bp)
    app.register_blueprint(recovery_bp)
    app.register_blueprint(vault_bp)
    app.register_blueprint(backup_bp)

    return app
