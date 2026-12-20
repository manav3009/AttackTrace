"""REST API endpoints for Endpoint Collectors, Analyst Actions, Threat Intel, and Live Queries."""

from __future__ import annotations

import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, jsonify, request, send_file
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
import io

from attacktrace.auth import get_current_user, hash_password, login_required, record_audit, verify_password
from attacktrace.correlation import build_timeline_and_graph
from attacktrace.detection import import_sigma_rule
from attacktrace.extensions import csrf, db, limiter, socketio
from attacktrace.models import (
    Agent,
    Alert,
    AppSetting,
    AuditLog,
    DetectionRule,
    Event,
    Incident,
    IncidentEvent,
    IncidentNote,
    ThreatIntelLookup,
    utcnow,
)
from attacktrace.normalizer import parse_uploaded_file
from attacktrace.pipeline import compute_dashboard_stats, emit_stats_update, get_offline_threshold_seconds, ingest_records
from attacktrace.reporting import build_incident_report_dict, generate_incident_pdf_bytes
from attacktrace.synthetic import generate_scenario
from attacktrace.threat_intel import lookup_indicator

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")


def _authenticate_agent() -> Agent | None:
    token = request.headers.get("X-Agent-Token", "").strip()
    if not token:
        auth_hdr = request.headers.get("Authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            token = auth_hdr[7:].strip()
    if not token or len(token) < 12:
        return None
    prefix = token[:12]
    candidates = Agent.query.filter_by(token_prefix=prefix).all()
    for agent in candidates:
        if check_password_hash(agent.token_hash, token):
            return agent
    return None


# ---------------- Collector Endpoints (Token Authenticated, CSRF Exempt) ----------------

@api_bp.route("/heartbeat", methods=["POST"])
@csrf.exempt
@limiter.limit("120 per minute")
def agent_heartbeat():
    agent = _authenticate_agent()
    if not agent:
        return jsonify({"error": "Invalid or missing agent token"}), 401

    data = request.get_json(silent=True) or {}
    if data.get("hostname"):
        agent.hostname = str(data["hostname"])[:255]
    if data.get("os_type"):
        agent.os_type = str(data["os_type"]).lower()[:32]
    if data.get("configured_sources") is not None and isinstance(data["configured_sources"], list):
        agent.configured_sources = json.dumps([str(s)[:128] for s in data["configured_sources"][:20]])
    if data.get("version"):
        agent.version = str(data["version"])[:32]

    ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr)
    if ip_addr and "," in ip_addr:
        ip_addr = ip_addr.split(",")[0].strip()
    if ip_addr:
        agent.ip_address = ip_addr[:64]

    agent.last_heartbeat = utcnow()
    agent.status = "online"
    db.session.commit()

    agent_dict = agent.to_dict(get_offline_threshold_seconds())
    socketio.emit("agent_heartbeat", agent_dict, namespace="/")
    emit_stats_update()
    return jsonify({"status": "ok", "agent": agent_dict})


@api_bp.route("/ingest", methods=["POST"])
@csrf.exempt
@limiter.limit("300 per minute")
def collector_ingest():
    agent = _authenticate_agent()
    if not agent:
        return jsonify({"error": "Invalid or missing agent token"}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "JSON object payload required"}), 400

    events = data.get("events")
    if not isinstance(events, list):
        return jsonify({"error": "'events' must be a list"}), 400
    if len(events) > 500:
        return jsonify({"error": "Batch size exceeds maximum of 500 events"}), 400

    ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr)
    if ip_addr and "," in ip_addr:
        ip_addr = ip_addr.split(",")[0].strip()
    if ip_addr:
        agent.ip_address = ip_addr[:64]

    result = ingest_records(
        events,
        agent=agent,
        default_hostname=agent.hostname,
        default_os=agent.os_type,
        default_source=f"agent:{agent.hostname}",
        is_synthetic=False,
    )
    return jsonify({"status": "ok", **result}), 200


@api_bp.route("/health", methods=["GET"])
def health_check():
    return jsonify({"status": "healthy", "service": "AttackTrace"})


@api_bp.route("/metrics", methods=["GET"])
@login_required
def api_metrics():
    total_rules = DetectionRule.query.count()
    sigma_rules = DetectionRule.query.filter_by(is_sigma=True).count()
    built_in_rules = total_rules - sigma_rules
    enabled_rules = DetectionRule.query.filter_by(enabled=True).count()
    return jsonify({
        "total_rules": total_rules,
        "built_in_rules": built_in_rules,
        "sigma_rules": sigma_rules,
        "enabled_rules": enabled_rules,
        "total_events": Event.query.count(),
        "total_alerts": Alert.query.count(),
        "total_incidents": Incident.query.count(),
    })


# ---------------- Analyst Web UI API Endpoints (Session + CSRF Protected) ----------------

@api_bp.route("/stats", methods=["GET"])
@login_required
def api_stats():
    return jsonify(compute_dashboard_stats())


@api_bp.route("/events", methods=["GET"])
@login_required
def api_events():
    q = Event.query
    hostname = request.args.get("hostname", "").strip()
    username = request.args.get("username", "").strip()
    source_ip = request.args.get("source_ip", "").strip()
    category = request.args.get("category", "").strip()
    severity = request.args.get("severity", "").strip()
    synthetic = request.args.get("synthetic", "").strip()
    search = request.args.get("q", "").strip()
    minutes = request.args.get("minutes", "").strip()

    if hostname:
        q = q.filter(Event.hostname.ilike(f"%{hostname}%"))
    if username:
        q = q.filter(Event.username.ilike(f"%{username}%"))
    if source_ip:
        q = q.filter(Event.source_ip.ilike(f"%{source_ip}%"))
    if category:
        q = q.filter(Event.event_category == category)
    if severity:
        q = q.filter(Event.severity == severity)
    if synthetic == "real":
        q = q.filter(Event.is_synthetic.is_(False))
    elif synthetic == "synthetic":
        q = q.filter(Event.is_synthetic.is_(True))
    if minutes.isdigit():
        cutoff = utcnow() - timedelta(minutes=int(minutes))
        q = q.filter(Event.event_timestamp >= cutoff)
    if search:
        like = f"%{search}%"
        q = q.filter(
            (Event.raw_event.ilike(like))
            | (Event.command_line.ilike(like))
            | (Event.process_name.ilike(like))
            | (Event.hostname.ilike(like))
            | (Event.username.ilike(like))
        )

    limit = min(int(request.args.get("limit", 100)), 500)
    rows = q.order_by(Event.event_timestamp.desc()).limit(limit).all()
    return jsonify({"events": [r.to_dict() for r in rows]})


@api_bp.route("/events/upload", methods=["POST"])
@login_required
def api_upload_logs():
    if "file" not in request.files:
        return jsonify({"error": "No file part provided"}), 400
    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({"error": "No file selected"}), 400

    safe_name = secure_filename(file.filename)
    if not safe_name:
        return jsonify({"error": "Invalid filename"}), 400

    ext = "." + safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""
    if ext not in current_app.config["ALLOWED_UPLOAD_EXTENSIONS"]:
        return jsonify({"error": f"Unsupported file type '{ext}'. Allowed: .json, .csv, .log, .txt"}), 400

    raw_bytes = file.read()
    if len(raw_bytes) > current_app.config["MAX_CONTENT_LENGTH"]:
        return jsonify({"error": "Uploaded file exceeds size limit"}), 413

    records = parse_uploaded_file(safe_name, raw_bytes)
    if not records:
        return jsonify({"error": "No valid log records could be parsed from file"}), 400

    res = ingest_records(records, default_source=f"upload:{safe_name}", is_synthetic=False)
    record_audit("upload_log_file", "file", safe_name, f"Ingested {res['ingested']} events from {safe_name}")
    return jsonify({"status": "ok", "filename": safe_name, **res})


@api_bp.route("/browser-stream", methods=["POST"])
@login_required
def api_browser_stream():
    """Ingest newly appended log lines streamed live from a visitor browser's File Watcher."""
    data = request.get_json(silent=True) or {}
    lines = data.get("lines")
    filename = secure_filename(str(data.get("filename", "browser_live.log"))) or "browser_live.log"
    hostname = str(data.get("hostname") or "").strip()[:255]
    if not hostname:
        ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr) or "visitor-pc"
        hostname = f"PC-{ip_addr.split(',')[0].strip()}"
    if not isinstance(lines, list) or not lines:
        return jsonify({"ingested": 0, "alerts_triggered": 0})

    records = []
    for ln in lines[:200]:
        text = str(ln).strip()
        if not text:
            continue
        records.append({
            "raw_line": text,
            "hostname": hostname,
            "collector_source": f"browser-live:{filename}",
        })
    res = ingest_records(
        records,
        default_hostname=hostname,
        default_source=f"browser-live:{filename}",
        is_synthetic=False,
    )
    return jsonify({"status": "ok", **res})


@api_bp.route("/quick-connect", methods=["POST"])
@login_required
def api_quick_connect():
    """Auto-register an endpoint collector and return a 1-line copy-paste command for any PC."""
    data = request.get_json(silent=True) or {}
    os_type = "linux" if str(data.get("os_type", "windows")).lower() == "linux" else "windows"
    hostname = str(data.get("hostname") or "").strip()[:255]
    if not hostname:
        hostname = f"{'LIN' if os_type == 'linux' else 'WIN'}-{uuid.uuid4().hex[:6].upper()}"
    name = str(data.get("name") or f"Quick-{hostname}")[:120]
    server_url = request.host_url.rstrip("/")

    raw_token = f"at_{secrets.token_urlsafe(32)}"
    sources = (
        ["System", "Security", "Microsoft-Windows-Sysmon/Operational"]
        if os_type == "windows"
        else ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog"]
    )
    agent = Agent(
        agent_uid=f"AGT-{uuid.uuid4().hex[:8].upper()}",
        name=name,
        hostname=hostname,
        os_type=os_type,
        token_hash=generate_password_hash(raw_token, method="pbkdf2:sha256:200000"),
        token_prefix=raw_token[:12],
        configured_sources=json.dumps(sources),
        status="pending",
    )
    db.session.add(agent)
    db.session.commit()
    record_audit("quick_connect_agent", "agent", agent.agent_uid, f"Quick connect {os_type} agent {hostname}")

    if os_type == "windows":
        one_liner = (
            f'pip install -q requests; '
            f'Invoke-WebRequest "{server_url}/download/collector/windows.py" -OutFile "$env:TEMP\\win_col.py"; '
            f'python "$env:TEMP\\win_col.py" --server "{server_url}" --token "{raw_token}" --channels System Security'
        )
    else:
        one_liner = (
            f'pip3 install -q requests && '
            f'curl -fsSL "{server_url}/download/collector/linux.py" -o /tmp/lin_col.py && '
            f'python3 /tmp/lin_col.py --server "{server_url}" --token "{raw_token}" --files /var/log/auth.log /var/log/syslog'
        )

    return jsonify({
        "status": "ok",
        "agent": agent.to_dict(get_offline_threshold_seconds()),
        "token": raw_token,
        "one_liner": one_liner,
        "launcher_url": f"{server_url}/download/launcher/{os_type}",
    }), 201


@api_bp.route("/alerts", methods=["GET"])
@login_required
def api_alerts():
    q = Alert.query
    severity = request.args.get("severity", "").strip()
    status = request.args.get("status", "").strip()
    if severity:
        q = q.filter(Alert.severity == severity)
    if status:
        q = q.filter(Alert.status == status)
    rows = q.order_by(Alert.detection_timestamp.desc()).limit(200).all()
    return jsonify({"alerts": [r.to_dict() for r in rows]})


@api_bp.route("/alerts/<int:alert_id>/status", methods=["POST"])
@login_required
def api_update_alert_status(alert_id: int):
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    data = request.get_json(silent=True) or {}
    new_status = str(data.get("status", "")).strip()
    new_class = str(data.get("classification", "")).strip()
    if new_status in {"new", "acknowledged", "investigating", "resolved", "false_positive"}:
        alert.status = new_status
        if new_status in {"acknowledged", "investigating", "resolved"}:
            user = get_current_user()
            alert.acknowledged_by = user.username if user else "analyst"
            alert.acknowledged_at = utcnow()
    if new_class in {"Suspicious Indicator", "Possible Incident", "Verified Finding"}:
        alert.classification = new_class
    db.session.commit()
    record_audit("update_alert", "alert", alert.alert_uid, f"status={alert.status}, classification={alert.classification}")
    socketio.emit("alert_updated", alert.to_dict(), namespace="/")
    emit_stats_update()
    return jsonify({"status": "ok", "alert": alert.to_dict()})


@api_bp.route("/incidents", methods=["GET", "POST"])
@login_required
def api_incidents():
    if request.method == "GET":
        rows = Incident.query.order_by(Incident.updated_at.desc()).limit(100).all()
        return jsonify({"incidents": [r.to_dict() for r in rows]})

    data = request.get_json(silent=True) or {}
    title = str(data.get("title", "")).strip()[:200]
    if not title:
        return jsonify({"error": "Incident title is required"}), 400
    sev = str(data.get("severity", "medium")).lower()
    if sev not in {"low", "medium", "high", "critical"}:
        sev = "medium"
    inc = Incident(
        incident_uid=f"INC-{uuid.uuid4().hex[:8].upper()}",
        title=title,
        summary=str(data.get("summary") or "Manually created SOC investigation incident."),
        severity=sev,
        confidence_score=60,
        confidence_label="Medium",
        status="New",
        affected_hosts=json.dumps([h.strip() for h in str(data.get("hosts", "")).split(",") if h.strip()]),
        related_users=json.dumps([u.strip() for u in str(data.get("users", "")).split(",") if u.strip()]),
        related_ips=json.dumps([i.strip() for i in str(data.get("ips", "")).split(",") if i.strip()]),
        correlation_reason="Manually opened by SOC analyst.",
    )
    db.session.add(inc)
    db.session.commit()
    record_audit("create_incident", "incident", inc.incident_uid, inc.title)
    socketio.emit("incident_update", inc.to_dict(), namespace="/")
    emit_stats_update()
    return jsonify({"status": "ok", "incident": inc.to_dict()}), 201


@api_bp.route("/incidents/<int:incident_id>", methods=["GET", "POST"])
@login_required
def api_incident_detail(incident_id: int):
    inc = db.session.get(Incident, incident_id)
    if not inc:
        return jsonify({"error": "Incident not found"}), 404

    if request.method == "GET":
        return jsonify(build_incident_report_dict(inc))

    data = request.get_json(silent=True) or {}
    user = get_current_user()
    actor = user.username if user else "analyst"
    changes = []

    new_status = data.get("status")
    if new_status in {"New", "Investigating", "Resolved"} and new_status != inc.status:
        changes.append(f"Status changed {inc.status} -> {new_status}")
        inc.status = new_status

    new_sev = data.get("severity")
    if new_sev in {"low", "medium", "high", "critical"} and new_sev != inc.severity:
        changes.append(f"Severity changed {inc.severity} -> {new_sev}")
        inc.severity = new_sev

    if "assigned_to" in data:
        inc.assigned_to = str(data["assigned_to"]).strip()[:80] or None
        changes.append(f"Assigned to {inc.assigned_to or 'Unassigned'}")

    if changes:
        db.session.add(
            IncidentNote(
                incident_id=inc.id,
                author_username=actor,
                note_type="status_change",
                content="; ".join(changes),
            )
        )

    note_text = str(data.get("note", "")).strip()
    if note_text:
        db.session.add(
            IncidentNote(
                incident_id=inc.id,
                author_username=actor,
                note_type="note",
                content=note_text,
            )
        )

    response_action = str(data.get("approved_response_action", "")).strip()
    if response_action:
        if not data.get("analyst_confirmed"):
            return jsonify({"error": "Explicit analyst approval confirmation is required for response actions."}), 400
        db.session.add(
            IncidentNote(
                incident_id=inc.id,
                author_username=actor,
                note_type="response_action",
                content=f"[ANALYST-APPROVED RESPONSE WORKFLOW] {response_action}",
            )
        )
        record_audit("approved_response_action", "incident", inc.incident_uid, response_action)

    inc.updated_at = utcnow()
    db.session.commit()
    if changes or note_text:
        record_audit("update_incident", "incident", inc.incident_uid, "; ".join(changes) or "Added investigation note")
    socketio.emit("incident_update", inc.to_dict(), namespace="/")
    emit_stats_update()
    return jsonify({"status": "ok", "incident": inc.to_dict()})


@api_bp.route("/timeline", methods=["GET"])
@login_required
def api_timeline():
    incident_id = request.args.get("incident_id", type=int)
    hostname = request.args.get("hostname", "").strip()
    username = request.args.get("username", "").strip()
    source_ip = request.args.get("source_ip", "").strip()
    return jsonify(build_timeline_and_graph(incident_id, hostname, username, source_ip))


@api_bp.route("/agents", methods=["GET", "POST"])
@login_required
def api_agents():
    threshold = get_offline_threshold_seconds()
    if request.method == "GET":
        agents = Agent.query.order_by(Agent.created_at.desc()).all()
        return jsonify({"agents": [a.to_dict(threshold) for a in agents]})

    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()[:120]
    hostname = str(data.get("hostname", "")).strip()[:255]
    os_type = str(data.get("os_type", "windows")).strip().lower()
    if os_type not in {"windows", "linux"}:
        os_type = "windows"
    if not name or not hostname:
        return jsonify({"error": "Agent name and hostname are required"}), 400

    sources = data.get("configured_sources")
    if not isinstance(sources, list):
        sources = (
            ["Security", "Microsoft-Windows-Sysmon/Operational"]
            if os_type == "windows"
            else ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog"]
        )

    raw_token = f"at_{secrets.token_urlsafe(32)}"
    agent = Agent(
        agent_uid=f"AGT-{uuid.uuid4().hex[:8].upper()}",
        name=name,
        hostname=hostname,
        os_type=os_type,
        token_hash=generate_password_hash(raw_token, method="pbkdf2:sha256:200000"),
        token_prefix=raw_token[:12],
        configured_sources=json.dumps(sources),
        status="pending",
    )
    db.session.add(agent)
    db.session.commit()
    record_audit("register_agent", "agent", agent.agent_uid, f"Registered {os_type} agent for {hostname}")
    emit_stats_update()
    return jsonify({"status": "ok", "agent": agent.to_dict(threshold), "token": raw_token}), 201


@api_bp.route("/agents/<int:agent_id>", methods=["DELETE"])
@login_required
def api_delete_agent(agent_id: int):
    agent = db.session.get(Agent, agent_id)
    if not agent:
        return jsonify({"error": "Agent not found"}), 404
    uid = agent.agent_uid
    db.session.delete(agent)
    db.session.commit()
    record_audit("revoke_agent", "agent", uid, "Deleted/revoked agent token")
    emit_stats_update()
    return jsonify({"status": "ok"})


@api_bp.route("/threat-intel/lookup", methods=["POST"])
@login_required
def api_threat_intel_lookup():
    data = request.get_json(silent=True) or {}
    indicator = str(data.get("indicator", "")).strip()
    force = bool(data.get("force", False))
    user = get_current_user()
    try:
        results = lookup_indicator(indicator, requested_by=user.username if user else "analyst", force_refresh=force)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    record_audit("threat_intel_lookup", "indicator", indicator, f"Providers queried: {len(results)}")
    return jsonify({"status": "ok", "results": results})


@api_bp.route("/reports/<int:incident_id>.json", methods=["GET"])
@login_required
def api_report_json(incident_id: int):
    inc = db.session.get(Incident, incident_id)
    if not inc:
        return jsonify({"error": "Incident not found"}), 404
    report = build_incident_report_dict(inc)
    record_audit("download_report_json", "incident", inc.incident_uid, "Downloaded JSON report")
    buf = io.BytesIO(json.dumps(report, indent=2).encode("utf-8"))
    return send_file(
        buf,
        mimetype="application/json",
        as_attachment=True,
        download_name=f"{inc.incident_uid}_report.json",
    )


@api_bp.route("/reports/<int:incident_id>.pdf", methods=["GET"])
@login_required
def api_report_pdf(incident_id: int):
    inc = db.session.get(Incident, incident_id)
    if not inc:
        return jsonify({"error": "Incident not found"}), 404
    pdf_bytes = generate_incident_pdf_bytes(inc)
    record_audit("download_report_pdf", "incident", inc.incident_uid, "Downloaded PDF report")
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{inc.incident_uid}_report.pdf",
    )


@api_bp.route("/rules/<int:rule_id>", methods=["POST"])
@login_required
def api_update_rule(rule_id: int):
    rule = db.session.get(DetectionRule, rule_id)
    if not rule:
        return jsonify({"error": "Rule not found"}), 404
    data = request.get_json(silent=True) or {}
    if "threshold" in data:
        rule.threshold = max(1, int(data["threshold"]))
    if "window_seconds" in data:
        rule.window_seconds = max(30, int(data["window_seconds"]))
    if "severity" in data and data["severity"] in {"low", "medium", "high", "critical"}:
        rule.severity = data["severity"]
    if "enabled" in data:
        rule.enabled = bool(data["enabled"])
    db.session.commit()
    record_audit("update_detection_rule", "rule", rule.rule_uid, f"threshold={rule.threshold}, window={rule.window_seconds}s, enabled={rule.enabled}")
    return jsonify({"status": "ok", "rule": rule.to_dict()})


@api_bp.route("/rules/sigma", methods=["POST"])
@login_required
def api_import_sigma():
    data = request.get_json(silent=True) or {}
    yaml_text = data.get("sigma_yaml", "")
    try:
        rule = import_sigma_rule(yaml_text)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400
    record_audit("import_sigma_rule", "rule", rule.rule_uid, rule.name)
    return jsonify({"status": "ok", "rule": rule.to_dict()}), 201


@api_bp.route("/settings", methods=["POST"])
@login_required
def api_update_settings():
    data = request.get_json(silent=True) or {}
    allowed_keys = {
        "baseline_known_ips",
        "correlation_window_minutes",
        "agent_offline_threshold_seconds",
        "sound_alerts_enabled",
        "browser_notifications_enabled",
    }
    for key in allowed_keys:
        if key in data:
            val = str(data[key]).strip()
            existing = db.session.get(AppSetting, key)
            if existing:
                existing.value = val
            else:
                db.session.add(AppSetting(key=key, value=val))
    db.session.commit()
    record_audit("update_settings", "settings", "global", f"Updated keys: {', '.join(k for k in allowed_keys if k in data)}")
    return jsonify({"status": "ok"})


@api_bp.route("/synthetic/run", methods=["POST"])
@login_required
def api_run_synthetic():
    data = request.get_json(silent=True) or {}
    scenario = str(data.get("scenario", "brute_force_and_compromise")).strip()
    try:
        res = generate_scenario(scenario)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    record_audit("run_synthetic_scenario", "synthetic", scenario, f"Ingested {res['ingested']} synthetic events")
    return jsonify({"status": "ok", **res})
