"""Downloadable JSON and PDF SOC Incident Report Generator."""

from __future__ import annotations

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from attacktrace.models import Alert, Event, Incident, IncidentEvent, IncidentNote


def _ascii_safe(text: str | None) -> str:
    """Sanitize strings for built-in PDF Helvetica core fonts."""
    if not text:
        return ""
    return text.encode("latin-1", errors="replace").decode("latin-1")


def build_incident_report_dict(incident: Incident) -> dict:
    alerts = Alert.query.filter_by(incident_id=incident.id).order_by(Alert.detection_timestamp.asc()).all()
    ies = (
        IncidentEvent.query.filter_by(incident_id=incident.id)
        .join(Event)
        .order_by(Event.event_timestamp.asc())
        .all()
    )
    notes = IncidentNote.query.filter_by(incident_id=incident.id).order_by(IncidentNote.created_at.asc()).all()

    mitre_refs = []
    seen_mitre = set()
    recommendations = []
    seen_recs = set()
    for a in alerts:
        if a.mitre_technique_id and a.mitre_technique_id not in seen_mitre:
            seen_mitre.add(a.mitre_technique_id)
            mitre_refs.append({
                "tactic": a.mitre_tactic,
                "technique_id": a.mitre_technique_id,
                "technique_name": a.mitre_technique_name,
                "url": a.mitre_url,
            })
        for rec in a.actions_list():
            if rec not in seen_recs:
                seen_recs.add(rec)
                recommendations.append(rec)

    return {
        "report_type": "AttackTrace SOC Incident Investigation Report",
        "incident": incident.to_dict(),
        "mitre_attack_associations": mitre_refs,
        "detection_alerts": [a.to_dict() for a in alerts],
        "chronological_timeline": [
            {
                "sequence": ie.sequence_order,
                "relationship_type": ie.relationship_type,
                "correlation_explanation": ie.correlation_explanation,
                "event": ie.event.to_dict(),
            }
            for ie in ies
            if ie.event
        ],
        "investigation_notes": [n.to_dict() for n in notes],
        "recommended_actions": recommendations,
    }


def generate_incident_pdf_bytes(incident: Incident) -> bytes:
    data = build_incident_report_dict(incident)
    inc = data["incident"]

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.add_page()

    # Header Banner
    pdf.set_fill_color(17, 24, 39)
    pdf.rect(10, 10, 190, 22, "F")
    pdf.set_xy(14, 14)
    pdf.set_text_color(56, 189, 248)
    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 7, "ATTACKTRACE - SOC INCIDENT REPORT", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(14)
    pdf.set_text_color(203, 213, 225)
    pdf.set_font("Helvetica", "", 9)
    pdf.cell(
        0,
        6,
        _ascii_safe(
            f"Incident ID: {inc['incident_uid']}  |  Status: {inc['status']}  |  Severity: {inc['severity'].upper()}  |  Confidence: {inc['confidence_label']} ({inc['confidence_score']}%)"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.ln(8)
    pdf.set_text_color(15, 23, 42)

    def section(title: str):
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_fill_color(226, 232, 240)
        pdf.cell(0, 8, _ascii_safe(f" {title}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=True)
        pdf.ln(2)

    def safe_multi(text: str, h: float = 5):
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, h, _ascii_safe(text), wrapmode="CHAR", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def kv(label: str, val: str):
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(42, 6, _ascii_safe(label + ":"), new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(pdf.epw - 42, 6, _ascii_safe(val or "N/A"), wrapmode="CHAR", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    section("1. Executive Summary & Scope")
    kv("Title", inc["title"])
    kv("Time Window", f"{inc['start_time']} to {inc['end_time']}")
    kv("Affected Hosts", ", ".join(inc["affected_hosts"]) or "None")
    kv("Related Users", ", ".join(inc["related_users"]) or "None")
    kv("Related Source IPs", ", ".join(inc["related_ips"]) or "None")
    kv("Progression", inc["progression_summary"])
    kv("Correlation Reason", inc["correlation_reason"])
    if inc["is_synthetic"]:
        kv("Data Classification", "SYNTHETIC TEST DATA (Lab Simulation)")
    pdf.ln(3)

    section("2. MITRE ATT&CK Associations")
    if data["mitre_attack_associations"]:
        for m in data["mitre_attack_associations"]:
            pdf.set_font("Helvetica", "B", 9)
            safe_multi(f"- [{m['technique_id']}] {m['technique_name']} ({m['tactic']})", 6)
            pdf.set_font("Helvetica", "", 8)
            safe_multi(f"  Reference: {m['url']}", 5)
    else:
        pdf.set_font("Helvetica", "", 9)
        safe_multi("No MITRE ATT&CK techniques mapped.", 6)
    pdf.ln(3)

    section("3. Triggered Detection Alerts")
    for a in data["detection_alerts"]:
        pdf.set_font("Helvetica", "B", 9)
        safe_multi(f"[{a['severity'].upper()}] {a['rule_uid']} - {a['rule_name']} ({a['classification']})", 5)
        pdf.set_font("Helvetica", "", 8)
        safe_multi(f"  Host: {a['hostname']} | User: {a['username'] or 'N/A'} | IP: {a['source_ip'] or 'N/A'} | Time: {a['detection_timestamp']}", 5)
        safe_multi(f"  Details: {a['description']}", 5)
        pdf.ln(1)
    pdf.ln(2)

    section("4. Chronological Attack Timeline & Evidence")
    for item in data["chronological_timeline"][:40]:
        ev = item["event"]
        rel = item["relationship_type"].upper()
        pdf.set_font("Helvetica", "B", 8)
        safe_multi(f"[{ev['event_timestamp']}] [{rel}] {ev['hostname']} | {ev['event_category']} | User: {ev['username'] or '-'} | IP: {ev['source_ip'] or '-'}", 5)
        pdf.set_font("Helvetica", "", 8)
        if ev["command_line"]:
            safe_multi(f"  Cmd: {ev['command_line'][:220]}", 4)
        safe_multi(f"  Correlation: {item['correlation_explanation']}", 4)
        safe_multi(f"  Raw: {ev['raw_event'][:220]}", 4)
        pdf.ln(1)
    pdf.ln(2)

    section("5. Analyst Investigation Notes & Response Log")
    if data["investigation_notes"]:
        for n in data["investigation_notes"]:
            pdf.set_font("Helvetica", "B", 8)
            safe_multi(f"[{n['created_at']}] {n['author_username']} ({n['note_type']}):", 5)
            pdf.set_font("Helvetica", "", 8)
            safe_multi(f"  {n['content']}", 5)
    else:
        pdf.set_font("Helvetica", "", 9)
        safe_multi("No analyst notes recorded yet.", 6)
    pdf.ln(2)

    section("6. Recommended Investigation & Response Actions")
    for rec in data["recommended_actions"]:
        pdf.set_font("Helvetica", "", 9)
        safe_multi(f"- {rec}", 5)

    out = pdf.output()
    if isinstance(out, str):
        return out.encode("latin-1")
    return bytes(out)
