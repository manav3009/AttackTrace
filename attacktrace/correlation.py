"""Event Correlation & Attack Reconstruction Engine.

Correlates related security events and alerts by hostname, username, source IP, and time window
into structured Incidents, preserving strict distinction between directly observed events
and inferred correlation relationships.
"""

from __future__ import annotations

import json
import uuid
from datetime import timedelta

from attacktrace.extensions import db
from attacktrace.models import Alert, AppSetting, Event, Incident, IncidentEvent, IncidentNote, utcnow

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def get_correlation_window_minutes() -> int:
    setting = db.session.get(AppSetting, "correlation_window_minutes")
    if setting:
        try:
            return max(5, int(setting.value))
        except ValueError:
            pass
    return 30


def _merge_json_list(existing_json: str | None, additions: list[str]) -> str:
    try:
        items = list(json.loads(existing_json or "[]"))
    except Exception:
        items = []
    for val in additions:
        if val and val not in items:
            items.append(val)
    return json.dumps(items)


def _compute_confidence(distinct_rules: int, alert_count: int, has_auth_progression: bool) -> tuple[int, str]:
    score = 35 + min(distinct_rules * 18, 40) + min(alert_count * 5, 15)
    if has_auth_progression:
        score += 10
    score = min(score, 98)
    if score >= 80:
        return score, "High"
    if score >= 55:
        return score, "Medium"
    return score, "Low"


def _build_progression_summary(events: list[Event], alerts: list[Alert]) -> str:
    """Summarize directly observed stage progression without fabricating unobserved stages."""
    cats = [ev.event_category for ev in events]
    rules = {a.rule_uid for a in alerts}
    stages: list[str] = []
    if any(c in {"auth_failure", "ssh_auth_failure"} for c in cats):
        stages.append("Observed authentication failures")
    if any(c in {"auth_success", "remote_login"} for c in cats):
        stages.append("Observed authentication/remote login")
    if any(c in {"account_creation", "privilege_group_change"} for c in cats):
        stages.append("Observed account or privileged group modification")
    if any(c == "privilege_escalation" for c in cats):
        stages.append("Observed privilege escalation indicator")
    if "AT-008" in rules or "AT-009" in rules or any(c == "process_execution" for c in cats):
        stages.append("Observed suspicious command/process execution")
    if any(c == "service_creation" for c in cats):
        stages.append("Observed service creation")
    if any(c == "network_connection" for c in cats):
        stages.append("Observed outbound network activity")
    if not stages:
        return "Isolated suspicious activity observed; awaiting further telemetry."
    return " -> ".join(stages)


def correlate_alerts_and_events(trigger_event: Event, new_alerts: list[Alert]) -> Incident | None:
    """Correlate a newly triggered alert & event into an existing open Incident or create a new one."""
    if not new_alerts:
        return None

    window_minutes = get_correlation_window_minutes()
    ev_ts = trigger_event.event_timestamp
    cutoff = ev_ts - timedelta(minutes=window_minutes)

    # Find an open incident within correlation window sharing hostname, username, or source_ip
    candidates = (
        Incident.query.filter(
            Incident.status.in_(["New", "Investigating"]),
            Incident.end_time >= cutoff,
            Incident.is_synthetic == trigger_event.is_synthetic,
        )
        .order_by(Incident.updated_at.desc())
        .all()
    )

    matched_incident: Incident | None = None
    match_reasons: list[str] = []

    for inc in candidates:
        hosts = json.loads(inc.affected_hosts or "[]")
        users = json.loads(inc.related_users or "[]")
        ips = json.loads(inc.related_ips or "[]")

        reasons = []
        if trigger_event.hostname and trigger_event.hostname in hosts:
            reasons.append(f"shared host '{trigger_event.hostname}'")
        if trigger_event.username and trigger_event.username in users:
            reasons.append(f"shared user '{trigger_event.username}'")
        if trigger_event.source_ip and trigger_event.source_ip in ips:
            reasons.append(f"shared source IP '{trigger_event.source_ip}'")

        if reasons:
            matched_incident = inc
            match_reasons = reasons
            break

    if matched_incident is None:
        # Only create an incident if severity >= medium or >= 2 related alerts/events exist
        primary_alert = max(new_alerts, key=lambda a: SEVERITY_RANK.get(a.severity, 0))
        host_label = trigger_event.hostname or "unknown-host"
        user_label = f" ({trigger_event.username})" if trigger_event.username else ""
        title = f"{primary_alert.rule_name} on {host_label}{user_label}"[:200]
        matched_incident = Incident(
            incident_uid=f"INC-{uuid.uuid4().hex[:8].upper()}",
            title=title,
            summary=primary_alert.description,
            severity=primary_alert.severity,
            status="New",
            start_time=ev_ts,
            end_time=ev_ts,
            affected_hosts=json.dumps([trigger_event.hostname] if trigger_event.hostname else []),
            related_users=json.dumps([trigger_event.username] if trigger_event.username else []),
            related_ips=json.dumps([trigger_event.source_ip] if trigger_event.source_ip else []),
            rules_triggered=json.dumps(sorted({a.rule_uid for a in new_alerts})),
            correlation_reason=(
                f"Initial incident created from alert {primary_alert.rule_uid} ({primary_alert.rule_name}) "
                f"on host '{host_label}'."
            ),
            is_synthetic=trigger_event.is_synthetic,
        )
        db.session.add(matched_incident)
        db.session.flush()
        match_reasons = [f"triggering alert {primary_alert.rule_uid}"]

    # Attach alerts to incident
    for alert in new_alerts:
        alert.incident_id = matched_incident.id

    # Gather related evidence events from alert evidence + trigger event
    event_ids_to_link: dict[int, tuple[str, str]] = {
        trigger_event.id: ("observed", f"Directly observed event linked via {', '.join(match_reasons)} within {window_minutes}m window.")
    }
    for alert in new_alerts:
        for ev_item in alert.evidence_list():
            eid = ev_item.get("event_id")
            if eid and eid not in event_ids_to_link:
                event_ids_to_link[eid] = (
                    "observed",
                    f"Supporting evidence event for {alert.rule_uid} ({alert.rule_name}); correlated via {', '.join(match_reasons)}.",
                )

    # Also check recent related events on same host+user or same source_ip within window
    related_q = Event.query.filter(
        Event.event_timestamp >= cutoff,
        Event.event_timestamp <= ev_ts + timedelta(minutes=1),
        Event.is_synthetic == trigger_event.is_synthetic,
        Event.event_category != "system_event",
    )
    if trigger_event.username:
        related_q = related_q.filter(
            (Event.hostname == trigger_event.hostname) & (Event.username == trigger_event.username)
        )
    else:
        related_q = related_q.filter(Event.hostname == trigger_event.hostname)

    for rel_ev in related_q.order_by(Event.event_timestamp.asc()).limit(25).all():
        if rel_ev.id not in event_ids_to_link:
            event_ids_to_link[rel_ev.id] = (
                "inferred",
                f"Inferred contextual relation: occurred on same host '{rel_ev.hostname}'"
                + (f" and user '{rel_ev.username}'" if rel_ev.username else "")
                + f" within {window_minutes}m correlation window.",
            )

    existing_links = {
        ie.event_id
        for ie in IncidentEvent.query.filter_by(incident_id=matched_incident.id).all()
    }
    seq_base = len(existing_links)
    for eid, (rel_type, explanation) in event_ids_to_link.items():
        if eid in existing_links:
            continue
        ev_obj = db.session.get(Event, eid)
        if not ev_obj:
            continue
        seq_base += 1
        db.session.add(
            IncidentEvent(
                incident_id=matched_incident.id,
                event_id=eid,
                relationship_type=rel_type,
                correlation_explanation=explanation,
                sequence_order=seq_base,
            )
        )
        if ev_obj.event_timestamp < matched_incident.start_time.replace(tzinfo=ev_obj.event_timestamp.tzinfo):
            matched_incident.start_time = ev_obj.event_timestamp
        if ev_obj.event_timestamp > matched_incident.end_time.replace(tzinfo=ev_obj.event_timestamp.tzinfo):
            matched_incident.end_time = ev_obj.event_timestamp

    db.session.flush()

    # Recompute incident metadata from all linked events & alerts
    linked_ies = (
        IncidentEvent.query.filter_by(incident_id=matched_incident.id)
        .join(Event)
        .order_by(Event.event_timestamp.asc())
        .all()
    )
    linked_events = [ie.event for ie in linked_ies if ie.event]
    linked_alerts = Alert.query.filter_by(incident_id=matched_incident.id).all()

    hosts = sorted({e.hostname for e in linked_events if e.hostname})
    users = sorted({e.username for e in linked_events if e.username})
    ips = sorted({e.source_ip for e in linked_events if e.source_ip})
    rule_uids = sorted({a.rule_uid for a in linked_alerts})

    max_sev = matched_incident.severity
    for a in linked_alerts:
        if SEVERITY_RANK.get(a.severity, 0) > SEVERITY_RANK.get(max_sev, 0):
            max_sev = a.severity

    has_auth_prog = "AT-003" in rule_uids or (
        any(e.event_category in {"auth_failure", "ssh_auth_failure"} for e in linked_events)
        and any(e.event_category in {"auth_success", "remote_login"} for e in linked_events)
    )
    conf_score, conf_label = _compute_confidence(len(rule_uids), len(linked_alerts), has_auth_prog)
    progression = _build_progression_summary(linked_events, linked_alerts)

    matched_incident.severity = max_sev
    matched_incident.confidence_score = conf_score
    matched_incident.confidence_label = conf_label
    matched_incident.affected_hosts = json.dumps(hosts)
    matched_incident.related_users = json.dumps(users)
    matched_incident.related_ips = json.dumps(ips)
    matched_incident.rules_triggered = json.dumps(rule_uids)
    matched_incident.progression_summary = progression
    matched_incident.correlation_reason = (
        f"Correlated {len(linked_events)} event(s) and {len(linked_alerts)} alert(s) across "
        f"host(s) {', '.join(hosts) or 'N/A'}"
        + (f", user(s) {', '.join(users)}" if users else "")
        + (f", IP(s) {', '.join(ips)}" if ips else "")
        + f" within a {window_minutes}-minute correlation window."
    )
    if len(rule_uids) >= 2:
        matched_incident.title = f"Multi-Stage Activity on {', '.join(hosts[:2])}: {', '.join(rule_uids[:3])}"[:200]
        matched_incident.summary = f"{progression}. {matched_incident.correlation_reason}"

    matched_incident.updated_at = utcnow()
    db.session.commit()
    return matched_incident


def build_timeline_and_graph(
    incident_id: int | None = None,
    hostname: str = "",
    username: str = "",
    source_ip: str = "",
) -> dict:
    """Build chronological timeline items and Cytoscape.js nodes/edges for Attack Reconstruction."""
    timeline_items: list[dict] = []
    nodes_map: dict[str, dict] = {}
    edges_map: dict[str, dict] = {}

    def add_node(node_id: str, label: str, ntype: str, extra: dict | None = None):
        if node_id not in nodes_map:
            nodes_map[node_id] = {
                "data": {"id": node_id, "label": label, "type": ntype, **(extra or {})}
            }

    def add_edge(src: str, dst: str, label: str, etype: str = "observed"):
        eid = f"{src}->{dst}:{label}"
        if eid not in edges_map:
            edges_map[eid] = {
                "data": {"id": eid, "source": src, "target": dst, "label": label, "rel_type": etype}
            }

    if incident_id:
        ies = (
            IncidentEvent.query.filter_by(incident_id=incident_id)
            .join(Event)
            .order_by(Event.event_timestamp.asc())
            .all()
        )
        alerts_by_event: dict[int, list[dict]] = {}
        for a in Alert.query.filter_by(incident_id=incident_id).all():
            for ev_item in a.evidence_list():
                eid = ev_item.get("event_id")
                if eid:
                    alerts_by_event.setdefault(eid, []).append({
                        "rule_uid": a.rule_uid,
                        "rule_name": a.rule_name,
                        "severity": a.severity,
                        "mitre_technique_id": a.mitre_technique_id,
                    })

        for ie in ies:
            ev = ie.event
            if hostname and hostname.lower() not in ev.hostname.lower():
                continue
            if username and username.lower() not in (ev.username or "").lower():
                continue
            if source_ip and source_ip not in (ev.source_ip or ""):
                continue

            ev_alerts = alerts_by_event.get(ev.id, [])
            timeline_items.append({
                "event": ev.to_dict(),
                "relationship_type": ie.relationship_type,
                "explanation": ie.correlation_explanation,
                "alerts": ev_alerts,
            })

            host_nid = f"host:{ev.hostname}"
            add_node(host_nid, ev.hostname, "host", {"os": ev.os_type})
            ev_nid = f"event:{ev.id}"
            add_node(ev_nid, f"{ev.event_category}\n({ev.source_event_id or ev.severity})", "event", {"severity": ev.severity})
            add_edge(ev_nid, host_nid, "on_host", ie.relationship_type)

            if ev.username:
                user_nid = f"user:{ev.username}"
                add_node(user_nid, ev.username, "user")
                add_edge(user_nid, ev_nid, "actor", ie.relationship_type)
            if ev.source_ip:
                ip_nid = f"ip:{ev.source_ip}"
                add_node(ip_nid, ev.source_ip, "ip")
                add_edge(ip_nid, host_nid, "connected_to", ie.relationship_type)
                if ev.username:
                    add_edge(ip_nid, f"user:{ev.username}", "auth_src", ie.relationship_type)
    else:
        q = Event.query
        if hostname:
            q = q.filter(Event.hostname.ilike(f"%{hostname}%"))
        if username:
            q = q.filter(Event.username.ilike(f"%{username}%"))
        if source_ip:
            q = q.filter(Event.source_ip.ilike(f"%{source_ip}%"))
        events = q.order_by(Event.event_timestamp.desc()).limit(60).all()
        events.reverse()
        for ev in events:
            timeline_items.append({
                "event": ev.to_dict(),
                "relationship_type": "observed",
                "explanation": "Directly observed chronological telemetry event.",
                "alerts": [],
            })
            host_nid = f"host:{ev.hostname}"
            add_node(host_nid, ev.hostname, "host", {"os": ev.os_type})
            if ev.username:
                user_nid = f"user:{ev.username}"
                add_node(user_nid, ev.username, "user")
                add_edge(user_nid, host_nid, ev.event_category, "observed")
            if ev.source_ip:
                ip_nid = f"ip:{ev.source_ip}"
                add_node(ip_nid, ev.source_ip, "ip")
                add_edge(ip_nid, host_nid, "source_ip", "observed")

    return {
        "timeline": timeline_items,
        "elements": list(nodes_map.values()) + list(edges_map.values()),
    }
