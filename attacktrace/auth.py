from dataclasses import dataclass
from functools import wraps
from flask import current_app, flash, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from attacktrace.extensions import db
from attacktrace.models import AuditLog, User, utcnow


@dataclass
class PublicAnalyst:
    id: int = 0
    username: str = "SOC Analyst"
    role: str = "analyst"
    is_active: bool = True
    is_public_mode: bool = True


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="pbkdf2:sha256:600000")


def verify_password(password_hash: str, password: str) -> bool:
    return check_password_hash(password_hash, password)


def has_any_user() -> bool:
    return db.session.query(User.id).first() is not None


def get_current_user():
    uid = session.get("user_id")
    if uid:
        user = db.session.get(User, uid)
        if user and user.is_active:
            return user
        session.pop("user_id", None)
    if not current_app.config.get("AUTH_REQUIRED", False):
        return PublicAnalyst()
    return None


def record_audit(
    action: str,
    target_type: str | None = None,
    target_id: str | None = None,
    details: str | None = None,
    actor: str | None = None,
) -> None:
    username = actor
    if not username:
        user = get_current_user()
        username = user.username if user else "system"
    ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr) if request else None
    if ip_addr and "," in ip_addr:
        ip_addr = ip_addr.split(",")[0].strip()
    log = AuditLog(
        actor_username=username,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        details=details,
        ip_address=ip_addr,
    )
    db.session.add(log)
    db.session.commit()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_app.config.get("AUTH_REQUIRED", False):
            return view(*args, **kwargs)
        if not has_any_user():
            if request.path.startswith("/api/"):
                return jsonify({"error": "First-time setup required"}), 401
            return redirect(url_for("views.setup"))
        user = get_current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            flash("Please sign in to access AttackTrace.", "warning")
            return redirect(url_for("views.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def login_user_session(user: User) -> None:
    session.clear()
    session["user_id"] = user.id
    session["username"] = user.username
    session["role"] = user.role
    session.permanent = True
    user.last_login_at = utcnow()
    db.session.commit()
