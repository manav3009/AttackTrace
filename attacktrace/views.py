"""Web UI Blueprint & Socket.IO real-time event handlers for all 11 AttackTrace pages."""

from __future__ import annotations

from flask import Blueprint, current_app, flash, redirect, render_template, request, send_file, session, url_for
from flask_socketio import emit
import io
import json
import os
import secrets
import uuid
from werkzeug.security import generate_password_hash

from attacktrace.auth import (
    get_current_user,
    has_any_user,
    hash_password,
    login_required,
    login_user_session,
    record_audit,
    verify_password,
)
from attacktrace.correlation import build_timeline_and_graph
from attacktrace.extensions import db, limiter, socketio
from attacktrace.mitre_data import MITRE_TECHNIQUES
from attacktrace.models import (
    Agent,
    Alert,
    AppSetting,
    AuditLog,
    DetectionRule,
    Event,
    Incident,
    IncidentNote,
    ThreatIntelLookup,
    User,
)
from attacktrace.pipeline import compute_dashboard_stats, get_offline_threshold_seconds
from attacktrace.synthetic import SCENARIOS

views_bp = Blueprint("views", __name__)


def _get_setting(key: str, default: str) -> str:
    row = db.session.get(AppSetting, key)
    return row.value if row else default


@views_bp.app_context_processor
def inject_globals():
    user = get_current_user()
    return {
        "current_user": user,
        "auth_required": bool(current_app.config.get("AUTH_REQUIRED", False)),
        "sound_alerts_enabled": _get_setting("sound_alerts_enabled", "false") == "true",
        "browser_notifications_enabled": _get_setting("browser_notifications_enabled", "false") == "true",
    }


@socketio.on("connect")
def handle_ws_connect():
    if current_app.config.get("AUTH_REQUIRED", False) and not session.get("user_id"):
        return False
    emit("dashboard_stats", compute_dashboard_stats())


# Downloadable Collectors & 1-Click Launchers for Any PC
@views_bp.route("/download/collector/<os_type>")
@login_required
def download_collector_script(os_type: str):
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if os_type in {"windows", "windows.py"}:
        path = os.path.join(base_dir, "collectors", "windows_collector.py")
        return send_file(path, as_attachment=True, download_name="windows_collector.py", mimetype="text/x-python")
    if os_type in {"linux", "linux.py"}:
        path = os.path.join(base_dir, "collectors", "linux_collector.py")
        return send_file(path, as_attachment=True, download_name="linux_collector.py", mimetype="text/x-python")
    return redirect(url_for("views.log_sources"))


@views_bp.route("/download/launcher/<os_type>")
@login_required
def download_quick_launcher(os_type: str):
    os_clean = "linux" if os_type == "linux" else "windows"
    server_url = request.host_url.rstrip("/")
    raw_token = f"at_{secrets.token_urlsafe(32)}"
    pc_name = (request.args.get("hostname") or f"PC-{uuid.uuid4().hex[:6].upper()}").strip()[:120]

    agent = Agent(
        agent_uid=f"AGT-{uuid.uuid4().hex[:8].upper()}",
        name=f"Auto-{pc_name}",
        hostname=pc_name,
        os_type=os_clean,
        token_hash=generate_password_hash(raw_token, method="pbkdf2:sha256:200000"),
        token_prefix=raw_token[:12],
        configured_sources=json.dumps(
            ["System", "Security", "Microsoft-Windows-Sysmon/Operational"]
            if os_clean == "windows"
            else ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog"]
        ),
        status="pending",
    )
    db.session.add(agent)
    db.session.commit()
    record_audit("download_quick_launcher", "agent", agent.agent_uid, f"Generated 1-click {os_clean} launcher")

    if os_clean == "windows":
        bat = (
            "@echo off\r\n"
            "echo ===================================================\r\n"
            "echo  AttackTrace Live Windows Log Collector\r\n"
            f"echo  Server: {server_url}\r\n"
            "echo ===================================================\r\n"
            "python -m pip install --quiet requests\r\n"
            f'powershell -NoProfile -Command "Invoke-WebRequest -Uri \'{server_url}/download/collector/windows.py\' -OutFile \'%TEMP%\\windows_collector.py\'"\r\n'
            f'python "%TEMP%\\windows_collector.py" --server "{server_url}" --token "{raw_token}" --channels System Security\r\n'
            "pause\r\n"
        )
        return send_file(
            io.BytesIO(bat.encode("utf-8")),
            as_attachment=True,
            download_name="attacktrace_connect_windows.bat",
            mimetype="application/octet-stream",
        )

    sh = (
        "#!/usr/bin/env bash\n"
        "set -e\n"
        f'SERVER="{server_url}"\n'
        f'TOKEN="{raw_token}"\n'
        'echo "Starting AttackTrace Live Linux Log Collector -> $SERVER"\n'
        "python3 -m pip install --quiet requests || true\n"
        'curl -fsSL "$SERVER/download/collector/linux.py" -o /tmp/attacktrace_linux_collector.py\n'
        'python3 /tmp/attacktrace_linux_collector.py --server "$SERVER" --token "$TOKEN" --files /var/log/auth.log /var/log/syslog\n'
    )
    return send_file(
        io.BytesIO(sh.encode("utf-8")),
        as_attachment=True,
        download_name="attacktrace_connect_linux.sh",
        mimetype="text/x-shellscript",
    )


# 1. LOGIN & FIRST-TIME ADMIN SETUP
@views_bp.route("/setup", methods=["GET", "POST"])
def setup():
    if has_any_user():
        return redirect(url_for("views.login"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if len(username) < 3:
            flash("Username must be at least 3 characters.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        else:
            admin = User(
                username=username,
                email=email or None,
                password_hash=hash_password(password),
                role="admin",
                is_active=True,
            )
            db.session.add(admin)
            db.session.commit()
            login_user_session(admin)
            record_audit("initial_admin_setup", "user", admin.username, "Created primary administrator account", actor=admin.username)
            flash("Administrator account created. Welcome to AttackTrace.", "success")
            return redirect(url_for("views.overview"))

    return render_template("setup.html")


@views_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("20 per minute")
def login():
    if not has_any_user():
        return redirect(url_for("views.setup"))
    if get_current_user():
        return redirect(url_for("views.overview"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()
        if user and user.is_active and verify_password(user.password_hash, password):
            login_user_session(user)
            record_audit("login", "user", user.username, "Successful analyst login", actor=user.username)
            next_url = request.args.get("next") or url_for("views.overview")
            if not next_url.startswith("/"):
                next_url = url_for("views.overview")
            return redirect(next_url)
        record_audit("login_failed", "user", username or "unknown", "Invalid credentials", actor=username or "anonymous")
        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@views_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    user = get_current_user()
    if user:
        record_audit("logout", "user", user.username, "User logged out", actor=user.username)
    session.clear()
    flash("Signed out safely.", "info")
    return redirect(url_for("views.login"))


# 2. OVERVIEW
@views_bp.route("/")
@login_required
def overview():
    stats = compute_dashboard_stats()
    latest_alerts = Alert.query.order_by(Alert.detection_timestamp.desc()).limit(8).all()
    recent_incidents = Incident.query.order_by(Incident.updated_at.desc()).limit(6).all()
    latest_events = Event.query.order_by(Event.received_timestamp.desc()).limit(15).all()
    return render_template(
        "overview.html",
        stats=stats,
        latest_alerts=[a.to_dict() for a in latest_alerts],
        recent_incidents=[i.to_dict() for i in recent_incidents],
        latest_events=[e.to_dict() for e in latest_events],
        scenarios=SCENARIOS,
    )


# 3. LIVE EVENTS
@views_bp.route("/events")
@login_required
def live_events():
    events = Event.query.order_by(Event.event_timestamp.desc()).limit(100).all()
    categories = [r[0] for r in db.session.query(Event.event_category).distinct().all() if r[0]]
    return render_template(
        "events.html",
        events=[e.to_dict() for e in events],
        categories=sorted(categories),
    )


# 4. SECURITY ALERTS
@views_bp.route("/alerts")
@login_required
def security_alerts():
    alerts = Alert.query.order_by(Alert.detection_timestamp.desc()).limit(150).all()
    return render_template("alerts.html", alerts=[a.to_dict() for a in alerts])


# 5. INCIDENTS
@views_bp.route("/incidents")
@login_required
def incidents():
    rows = Incident.query.order_by(Incident.updated_at.desc()).all()
    return render_template("incidents.html", incidents=[i.to_dict() for i in rows])


@views_bp.route("/incidents/<int:incident_id>")
@login_required
def incident_detail(incident_id: int):
    inc = db.session.get(Incident, incident_id)
    if not inc:
        flash("Incident not found.", "warning")
        return redirect(url_for("views.incidents"))
    alerts = Alert.query.filter_by(incident_id=inc.id).order_by(Alert.detection_timestamp.asc()).all()
    notes = IncidentNote.query.filter_by(incident_id=inc.id).order_by(IncidentNote.created_at.desc()).all()
    tl = build_timeline_and_graph(incident_id=inc.id)
    return render_template(
        "incident_detail.html",
        incident=inc.to_dict(),
        alerts=[a.to_dict() for a in alerts],
        notes=[n.to_dict() for n in notes],
        timeline=tl["timeline"],
        graph_elements=tl["elements"],
    )


# 6. ATTACK TIMELINE
@views_bp.route("/timeline")
@login_required
def attack_timeline():
    incident_id = request.args.get("incident_id", type=int)
    incidents_list = Incident.query.order_by(Incident.updated_at.desc()).all()
    if not incident_id and incidents_list:
        incident_id = incidents_list[0].id
    tl = build_timeline_and_graph(incident_id=incident_id)
    selected_inc = db.session.get(Incident, incident_id) if incident_id else None
    return render_template(
        "timeline.html",
        incidents=[i.to_dict() for i in incidents_list],
        selected_incident=selected_inc.to_dict() if selected_inc else None,
        timeline=tl["timeline"],
        graph_elements=tl["elements"],
    )


# 7. LOG SOURCES
@views_bp.route("/sources")
@login_required
def log_sources():
    threshold = get_offline_threshold_seconds()
    agents = [a.to_dict(threshold) for a in Agent.query.order_by(Agent.created_at.desc()).all()]
    server_url = request.host_url.rstrip("/")
    return render_template("sources.html", agents=agents, server_url=server_url)


# 8. THREAT INTELLIGENCE
@views_bp.route("/threat-intel")
@login_required
def threat_intel():
    from flask import current_app
    lookups = ThreatIntelLookup.query.order_by(ThreatIntelLookup.looked_up_at.desc()).limit(50).all()
    recent_ips = [
        r[0]
        for r in db.session.query(Event.source_ip)
        .filter(Event.source_ip.isnot(None), Event.source_ip != "")
        .distinct()
        .limit(20)
        .all()
    ]
    return render_template(
        "threat_intel.html",
        lookups=[l.to_dict() for l in lookups],
        recent_ips=recent_ips,
        abuseipdb_configured=bool(current_app.config.get("ABUSEIPDB_API_KEY")),
        virustotal_configured=bool(current_app.config.get("VIRUSTOTAL_API_KEY")),
    )


# 9. MITRE ATT&CK
@views_bp.route("/mitre")
@login_required
def mitre_matrix():
    rules = DetectionRule.query.order_by(DetectionRule.rule_uid.asc()).all()
    alert_counts = {}
    for al in Alert.query.all():
        if al.mitre_technique_id:
            alert_counts[al.mitre_technique_id] = alert_counts.get(al.mitre_technique_id, 0) + 1
    return render_template(
        "mitre.html",
        techniques=list(MITRE_TECHNIQUES.values()),
        rules=[r.to_dict() for r in rules],
        alert_counts=alert_counts,
    )


# 10. REPORTS
@views_bp.route("/reports")
@login_required
def reports():
    incidents_list = Incident.query.order_by(Incident.updated_at.desc()).all()
    return render_template("reports.html", incidents=[i.to_dict() for i in incidents_list])


# 11. SETTINGS
@views_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST" and request.form.get("action") == "change_password":
        user = get_current_user()
        curr_pw = request.form.get("current_password", "")
        new_pw = request.form.get("new_password", "")
        if not verify_password(user.password_hash, curr_pw):
            flash("Current password is incorrect.", "danger")
        elif len(new_pw) < 8:
            flash("New password must be at least 8 characters.", "danger")
        else:
            user.password_hash = hash_password(new_pw)
            db.session.commit()
            record_audit("change_password", "user", user.username, "Changed administrator password")
            flash("Password updated successfully.", "success")
        return redirect(url_for("views.settings"))

    rules = DetectionRule.query.order_by(DetectionRule.rule_uid.asc()).all()
    audits = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(50).all()
    return render_template(
        "settings.html",
        rules=[r.to_dict() for r in rules],
        audits=[a.to_dict() for a in audits],
        scenarios=SCENARIOS,
        baseline_known_ips=_get_setting("baseline_known_ips", "127.0.0.1,::1,10.0.0.0/8,192.168.0.0/16"),
        correlation_window_minutes=_get_setting("correlation_window_minutes", "30"),
        agent_offline_threshold_seconds=_get_setting("agent_offline_threshold_seconds", "120"),
    )
