"""End-to-end event ingestion pipeline: normalize -> deduplicate -> persist -> detect -> correlate -> broadcast."""

from __future__ import annotations

import json
from datetime import timedelta

from sqlalchemy import func

from attacktrace.correlation import correlate_alerts_and_events
from attacktrace.detection import evaluate_event
from attacktrace.extensions import db, socketio
from attacktrace.models import Agent, AppSetting, Alert, Event, Incident, utcnow
from attacktrace.normalizer import normalize_event


def get_offline_threshold_seconds() -> int:
    setting = db.session.get(AppSetting, "agent_offline_threshold_seconds")
    if setting:
        try:
            return max(30, int(setting.value))
        except ValueError:
            pass
    return 120


def compute_dashboard_stats() -> dict:
    """Compute live database-backed KPIs and chart datasets (never hardcoded)."""
    now = utcnow()
    one_min_ago = now - timedelta(minutes=1)
    thirty_mins_ago = now - timedelta(minutes=30)

    total_events = db.session.query(func.count(Event.id)).scalar() or 0
    synthetic_events = db.session.query(func.count(Event.id)).filter(Event.is_synthetic.is_(True)).scalar() or 0
    real_events = total_events - synthetic_events
    events_per_min = (
        db.session.query(func.count(Event.id)).filter(Event.received_timestamp >= one_min_ago).scalar() or 0
    )
    suspicious_events = (
        db.session.query(func.count(Event.id)).filter(Event.severity.in_(["medium", "high", "critical"])).scalar() or 0
    )

    alert_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for sev, cnt in db.session.query(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all():
        if sev in alert_counts:
            alert_counts[sev] = cnt

    open_incidents = (
        db.session.query(func.count(Incident.id)).filter(Incident.status.in_(["New", "Investigating"])).scalar() or 0
    )

    threshold = get_offline_threshold_seconds()
    agents = [a.to_dict(threshold) for a in Agent.query.all()]
    connected_agents = sum(1 for a in agents if a["status"] == "online")
    disconnected_agents = sum(1 for a in agents if a["status"] == "disconnected")

    latest_event = Event.query.order_by(Event.received_timestamp.desc()).first()

    # Event volume over last 12 buckets (5 min each or recent 30 mins by 2.5 min / minute)
    recent_events = (
        Event.query.filter(Event.received_timestamp >= thirty_mins_ago)
        .order_by(Event.received_timestamp.asc())
        .all()
    )
    volume_buckets: dict[str, dict[str, int]] = {}
    for i in range(15, -1, -1):
        bucket_dt = now - timedelta(minutes=i * 2)
        label = bucket_dt.strftime("%H:%M")
        volume_buckets[label] = {"real": 0, "synthetic": 0}

    bucket_keys = list(volume_buckets.keys())
    for ev in recent_events:
        rts = ev.received_timestamp
        if rts.tzinfo is None:
            from datetime import timezone
            rts = rts.replace(tzinfo=timezone.utc)
        mins_ago = max(0, int((now - rts).total_seconds() // 120))
        idx = max(0, min(len(bucket_keys) - 1, len(bucket_keys) - 1 - mins_ago))
        bkey = bucket_keys[idx]
        if ev.is_synthetic:
            volume_buckets[bkey]["synthetic"] += 1
        else:
            volume_buckets[bkey]["real"] += 1

    # Host-based activity (top 8 hosts)
    host_rows = (
        db.session.query(Event.hostname, func.count(Event.id))
        .group_by(Event.hostname)
        .order_by(func.count(Event.id).desc())
        .limit(8)
        .all()
    )

    return {
        "total_events": total_events,
        "real_events": real_events,
        "synthetic_events": synthetic_events,
        "events_per_minute": events_per_min,
        "suspicious_events": suspicious_events,
        "alerts": alert_counts,
        "total_alerts": sum(alert_counts.values()),
        "open_incidents": open_incidents,
        "connected_agents": connected_agents,
        "disconnected_agents": disconnected_agents,
        "total_agents": len(agents),
        "last_event_received": latest_event.received_timestamp.isoformat() if latest_event else None,
        "volume_chart": {
            "labels": list(volume_buckets.keys()),
            "real": [v["real"] for v in volume_buckets.values()],
            "synthetic": [v["synthetic"] for v in volume_buckets.values()],
        },
        "host_chart": {
            "labels": [r[0] for r in host_rows],
            "counts": [r[1] for r in host_rows],
        },
    }


def emit_stats_update() -> None:
    try:
        stats = compute_dashboard_stats()
        socketio.emit("dashboard_stats", stats, namespace="/")
    except Exception:
        pass


def ingest_records(
    raw_records: list,
    agent: Agent | None = None,
    default_hostname: str = "unknown-host",
    default_os: str = "unknown",
    default_source: str = "api_ingest",
    is_synthetic: bool = False,
) -> dict:
    """Normalize, deduplicate, persist, detect, correlate, and emit real-time SocketIO updates."""
    ingested_events: list[Event] = []
    duplicate_count = 0
    invalid_count = 0
    triggered_alerts = []
    updated_incidents: dict[int, Incident] = {}

    for rec in raw_records:
        norm = normalize_event(
            rec,
            default_hostname=agent.hostname if agent else default_hostname,
            default_os=agent.os_type if agent else default_os,
            default_source=default_source,
            is_synthetic=is_synthetic,
        )
        if not norm:
            invalid_count += 1
            continue

        # Deduplicate
        if Event.query.filter_by(event_uid=norm["event_uid"]).first():
            duplicate_count += 1
            continue

        ev = Event(
            event_uid=norm["event_uid"],
            event_timestamp=norm["event_timestamp"],
            received_timestamp=norm["received_timestamp"],
            hostname=norm["hostname"],
            os_type=norm["os_type"],
            username=norm["username"],
            source_ip=norm["source_ip"],
            destination_ip=norm["destination_ip"],
            event_category=norm["event_category"],
            source_event_id=norm["source_event_id"],
            process_name=norm["process_name"],
            command_line=norm["command_line"],
            severity=norm["severity"],
            raw_event=norm["raw_event"],
            collector_source=norm["collector_source"],
            agent_id=agent.id if agent else None,
            is_synthetic=norm["is_synthetic"],
            parsed_meta=json.dumps(norm["parsed_meta"]),
        )
        db.session.add(ev)
        db.session.flush()
        ingested_events.append(ev)

        if agent:
            agent.events_received = (agent.events_received or 0) + 1
            agent.last_heartbeat = utcnow()
            agent.status = "online"

    db.session.commit()

    # Evaluate detection & correlation in chronological order
    ingested_events.sort(key=lambda e: e.event_timestamp)
    for ev in ingested_events:
        alerts = evaluate_event(ev)
        if alerts:
            triggered_alerts.extend(alerts)
            inc = correlate_alerts_and_events(ev, alerts)
            if inc:
                updated_incidents[inc.id] = inc

    # Emit live WebSocket notifications
    for ev in ingested_events[-25:]:
        socketio.emit("new_event", ev.to_dict(), namespace="/")
    for al in triggered_alerts:
        socketio.emit("new_alert", al.to_dict(), namespace="/")
    for inc in updated_incidents.values():
        socketio.emit("incident_update", inc.to_dict(), namespace="/")
    if agent:
        socketio.emit("agent_heartbeat", agent.to_dict(get_offline_threshold_seconds()), namespace="/")
    if ingested_events or triggered_alerts:
        emit_stats_update()

    return {
        "ingested": len(ingested_events),
        "duplicates": duplicate_count,
        "invalid": invalid_count,
        "alerts_triggered": len(triggered_alerts),
        "incidents_updated": [inc.incident_uid for inc in updated_incidents.values()],
    }
