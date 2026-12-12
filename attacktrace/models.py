from datetime import datetime, timezone
import json
from sqlalchemy import Index, UniqueConstraint
from attacktrace.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(160), nullable=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="admin")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)


class Agent(db.Model):
    __tablename__ = "agents"

    id = db.Column(db.Integer, primary_key=True)
    agent_uid = db.Column(db.String(64), unique=True, nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    hostname = db.Column(db.String(255), nullable=False, index=True)
    os_type = db.Column(db.String(32), nullable=False)  # windows | linux
    ip_address = db.Column(db.String(64), nullable=True)
    token_hash = db.Column(db.String(256), nullable=False)
    token_prefix = db.Column(db.String(16), nullable=False)
    configured_sources = db.Column(db.Text, nullable=False, default="[]")
    status = db.Column(db.String(32), nullable=False, default="pending")  # online | disconnected | pending
    last_heartbeat = db.Column(db.DateTime(timezone=True), nullable=True)
    events_received = db.Column(db.Integer, nullable=False, default=0)
    version = db.Column(db.String(32), nullable=True, default="1.0.0")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    def sources_list(self) -> list[str]:
        try:
            return json.loads(self.configured_sources or "[]")
        except Exception:
            return []

    def to_dict(self, offline_threshold_seconds: int = 120) -> dict:
        now = utcnow()
        computed_status = self.status
        if self.last_heartbeat:
            hb = self.last_heartbeat
            if hb.tzinfo is None:
                hb = hb.replace(tzinfo=timezone.utc)
            delta = (now - hb).total_seconds()
            computed_status = "online" if delta <= offline_threshold_seconds else "disconnected"
        elif self.status != "pending":
            computed_status = "disconnected"

        return {
            "id": self.id,
            "agent_uid": self.agent_uid,
            "name": self.name,
            "hostname": self.hostname,
            "os_type": self.os_type,
            "ip_address": self.ip_address or "N/A",
            "token_prefix": self.token_prefix,
            "configured_sources": self.sources_list(),
            "status": computed_status,
            "last_heartbeat": to_iso(self.last_heartbeat),
            "events_received": self.events_received,
            "version": self.version or "1.0.0",
            "created_at": to_iso(self.created_at),
        }


class Event(db.Model):
    __tablename__ = "events"

    id = db.Column(db.Integer, primary_key=True)
    event_uid = db.Column(db.String(128), unique=True, nullable=False, index=True)
    event_timestamp = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    received_timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    hostname = db.Column(db.String(255), nullable=False, index=True)
    os_type = db.Column(db.String(32), nullable=False, default="unknown")
    username = db.Column(db.String(128), nullable=True, index=True)
    source_ip = db.Column(db.String(64), nullable=True, index=True)
    destination_ip = db.Column(db.String(64), nullable=True)
    event_category = db.Column(db.String(64), nullable=False, index=True)
    source_event_id = db.Column(db.String(64), nullable=True)
    process_name = db.Column(db.String(255), nullable=True)
    command_line = db.Column(db.Text, nullable=True)
    severity = db.Column(db.String(16), nullable=False, default="info", index=True)
    raw_event = db.Column(db.Text, nullable=False)
    collector_source = db.Column(db.String(128), nullable=False)
    agent_id = db.Column(db.Integer, db.ForeignKey("agents.id", ondelete="SET NULL"), nullable=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False, index=True)
    parsed_meta = db.Column(db.Text, nullable=True, default="{}")

    __table_args__ = (
        Index("ix_events_host_time", "hostname", "event_timestamp"),
        Index("ix_events_user_time", "username", "event_timestamp"),
        Index("ix_events_ip_time", "source_ip", "event_timestamp"),
    )

    def meta_dict(self) -> dict:
        try:
            return json.loads(self.parsed_meta or "{}")
        except Exception:
            return {}

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "event_uid": self.event_uid,
            "event_timestamp": to_iso(self.event_timestamp),
            "received_timestamp": to_iso(self.received_timestamp),
            "hostname": self.hostname,
            "os_type": self.os_type,
            "username": self.username or "",
            "source_ip": self.source_ip or "",
            "destination_ip": self.destination_ip or "",
            "event_category": self.event_category,
            "source_event_id": self.source_event_id or "",
            "process_name": self.process_name or "",
            "command_line": self.command_line or "",
            "severity": self.severity,
            "raw_event": self.raw_event,
            "collector_source": self.collector_source,
            "agent_id": self.agent_id,
            "is_synthetic": self.is_synthetic,
            "meta": self.meta_dict(),
        }


class DetectionRule(db.Model):
    __tablename__ = "detection_rules"

    id = db.Column(db.Integer, primary_key=True)
    rule_uid = db.Column(db.String(64), unique=True, nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(16), nullable=False, default="medium")
    category = db.Column(db.String(64), nullable=False)
    threshold = db.Column(db.Integer, nullable=False, default=1)
    window_seconds = db.Column(db.Integer, nullable=False, default=300)
    mitre_tactic = db.Column(db.String(80), nullable=True)
    mitre_technique_id = db.Column(db.String(32), nullable=True)
    mitre_technique_name = db.Column(db.String(160), nullable=True)
    mitre_url = db.Column(db.String(255), nullable=True)
    recommended_actions = db.Column(db.Text, nullable=False, default="[]")
    classification_default = db.Column(db.String(40), nullable=False, default="Suspicious Indicator")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    is_sigma = db.Column(db.Boolean, nullable=False, default=False)
    sigma_yaml = db.Column(db.Text, nullable=True)
    config_json = db.Column(db.Text, nullable=False, default="{}")
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    def actions_list(self) -> list[str]:
        try:
            return json.loads(self.recommended_actions or "[]")
        except Exception:
            return []

    def config_dict(self) -> dict:
        try:
            return json.loads(self.config_json or "{}")
        except Exception:
            return {}

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "rule_uid": self.rule_uid,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "category": self.category,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique_id": self.mitre_technique_id,
            "mitre_technique_name": self.mitre_technique_name,
            "mitre_url": self.mitre_url,
            "recommended_actions": self.actions_list(),
            "classification_default": self.classification_default,
            "enabled": self.enabled,
            "is_sigma": self.is_sigma,
            "config": self.config_dict(),
        }


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)
    incident_uid = db.Column(db.String(64), unique=True, nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    summary = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(16), nullable=False, default="medium", index=True)
    confidence_score = db.Column(db.Integer, nullable=False, default=65)
    confidence_label = db.Column(db.String(16), nullable=False, default="Medium")
    status = db.Column(db.String(32), nullable=False, default="New", index=True)  # New | Investigating | Resolved
    start_time = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    end_time = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    affected_hosts = db.Column(db.Text, nullable=False, default="[]")
    related_users = db.Column(db.Text, nullable=False, default="[]")
    related_ips = db.Column(db.Text, nullable=False, default="[]")
    rules_triggered = db.Column(db.Text, nullable=False, default="[]")
    correlation_reason = db.Column(db.Text, nullable=False, default="")
    progression_summary = db.Column(db.Text, nullable=False, default="")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False, index=True)
    assigned_to = db.Column(db.String(80), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    alerts = db.relationship("Alert", backref="incident", lazy="dynamic")
    notes = db.relationship("IncidentNote", backref="incident", lazy="dynamic", order_by="IncidentNote.created_at.desc()")

    def _json_list(self, val: str | None) -> list[str]:
        try:
            return json.loads(val or "[]")
        except Exception:
            return []

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "incident_uid": self.incident_uid,
            "title": self.title,
            "summary": self.summary,
            "severity": self.severity,
            "confidence_score": self.confidence_score,
            "confidence_label": self.confidence_label,
            "status": self.status,
            "start_time": to_iso(self.start_time),
            "end_time": to_iso(self.end_time),
            "affected_hosts": self._json_list(self.affected_hosts),
            "related_users": self._json_list(self.related_users),
            "related_ips": self._json_list(self.related_ips),
            "rules_triggered": self._json_list(self.rules_triggered),
            "correlation_reason": self.correlation_reason,
            "progression_summary": self.progression_summary,
            "is_synthetic": self.is_synthetic,
            "assigned_to": self.assigned_to or "Unassigned",
            "alert_count": self.alerts.count(),
            "created_at": to_iso(self.created_at),
            "updated_at": to_iso(self.updated_at),
        }


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    alert_uid = db.Column(db.String(64), unique=True, nullable=False, index=True)
    rule_id = db.Column(db.Integer, db.ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True)
    rule_uid = db.Column(db.String(64), nullable=False, index=True)
    rule_name = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(16), nullable=False, index=True)
    classification = db.Column(db.String(40), nullable=False, default="Suspicious Indicator")
    hostname = db.Column(db.String(255), nullable=False, index=True)
    username = db.Column(db.String(128), nullable=True, index=True)
    source_ip = db.Column(db.String(64), nullable=True, index=True)
    detection_timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    threshold_info = db.Column(db.String(160), nullable=True)
    evidence_json = db.Column(db.Text, nullable=False, default="[]")
    recommended_actions = db.Column(db.Text, nullable=False, default="[]")
    mitre_tactic = db.Column(db.String(80), nullable=True)
    mitre_technique_id = db.Column(db.String(32), nullable=True)
    mitre_technique_name = db.Column(db.String(160), nullable=True)
    mitre_url = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(32), nullable=False, default="new", index=True)  # new | acknowledged | investigating | resolved | false_positive
    acknowledged_by = db.Column(db.String(80), nullable=True)
    acknowledged_at = db.Column(db.DateTime(timezone=True), nullable=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False, index=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)

    def evidence_list(self) -> list[dict]:
        try:
            return json.loads(self.evidence_json or "[]")
        except Exception:
            return []

    def actions_list(self) -> list[str]:
        try:
            return json.loads(self.recommended_actions or "[]")
        except Exception:
            return []

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "alert_uid": self.alert_uid,
            "rule_uid": self.rule_uid,
            "rule_name": self.rule_name,
            "description": self.description,
            "severity": self.severity,
            "classification": self.classification,
            "hostname": self.hostname,
            "username": self.username or "",
            "source_ip": self.source_ip or "",
            "detection_timestamp": to_iso(self.detection_timestamp),
            "threshold_info": self.threshold_info or "",
            "evidence": self.evidence_list(),
            "recommended_actions": self.actions_list(),
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique_id": self.mitre_technique_id,
            "mitre_technique_name": self.mitre_technique_name,
            "mitre_url": self.mitre_url,
            "status": self.status,
            "acknowledged_by": self.acknowledged_by,
            "acknowledged_at": to_iso(self.acknowledged_at),
            "is_synthetic": self.is_synthetic,
            "incident_id": self.incident_id,
        }


class IncidentEvent(db.Model):
    __tablename__ = "incident_events"

    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    event_id = db.Column(db.Integer, db.ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True)
    relationship_type = db.Column(db.String(24), nullable=False, default="observed")  # observed | inferred
    correlation_explanation = db.Column(db.Text, nullable=False, default="")
    sequence_order = db.Column(db.Integer, nullable=False, default=0)
    added_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    event = db.relationship("Event", lazy="joined")

    __table_args__ = (UniqueConstraint("incident_id", "event_id", name="uq_incident_event"),)


class IncidentNote(db.Model):
    __tablename__ = "incident_notes"

    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    author_username = db.Column(db.String(80), nullable=False)
    note_type = db.Column(db.String(32), nullable=False, default="note")  # note | response_action | status_change
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "author_username": self.author_username,
            "note_type": self.note_type,
            "content": self.content,
            "created_at": to_iso(self.created_at),
        }


class ThreatIntelLookup(db.Model):
    __tablename__ = "threat_intel_lookups"

    id = db.Column(db.Integer, primary_key=True)
    indicator = db.Column(db.String(255), nullable=False, index=True)
    indicator_type = db.Column(db.String(16), nullable=False)  # ip | domain
    provider = db.Column(db.String(64), nullable=False)
    verdict = db.Column(db.String(64), nullable=False)
    confidence_score = db.Column(db.Integer, nullable=True)
    details_json = db.Column(db.Text, nullable=False, default="{}")
    error_message = db.Column(db.Text, nullable=True)
    looked_up_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    requested_by = db.Column(db.String(80), nullable=False, default="analyst")

    def to_dict(self) -> dict:
        try:
            details = json.loads(self.details_json or "{}")
        except Exception:
            details = {}
        return {
            "id": self.id,
            "indicator": self.indicator,
            "indicator_type": self.indicator_type,
            "provider": self.provider,
            "verdict": self.verdict,
            "confidence_score": self.confidence_score,
            "details": details,
            "error_message": self.error_message,
            "looked_up_at": to_iso(self.looked_up_at),
            "requested_by": self.requested_by,
        }


class AppSetting(db.Model):
    __tablename__ = "app_settings"

    key = db.Column(db.String(80), primary_key=True)
    value = db.Column(db.Text, nullable=False)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    actor_username = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(120), nullable=False)
    target_type = db.Column(db.String(64), nullable=True)
    target_id = db.Column(db.String(64), nullable=True)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "actor_username": self.actor_username,
            "action": self.action,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "details": self.details,
            "ip_address": self.ip_address,
            "created_at": to_iso(self.created_at),
        }
