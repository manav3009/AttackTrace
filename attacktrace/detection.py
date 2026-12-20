"""Configurable security detection engine with default rules and Sigma YAML support."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import uuid
from datetime import timedelta

import yaml

from attacktrace.extensions import db
from attacktrace.mitre_data import get_mitre_technique
from attacktrace.models import Alert, AppSetting, DetectionRule, Event, utcnow

POWERSHELL_PATTERNS = [
    r"(?i)(?:-enc|-encodedcommand)\b",
    r"(?i)\bfrombase64string\b",
    r"(?i)\binvoke-expression\b",
    r"(?i)(?:^|\s|;)iex\s*\(?",
    r"(?i)\bdownloadstring\b",
    r"(?i)\bdownloadfile\b",
    r"(?i)\bnet\.webclient\b",
    r"(?i)(?:-w\s+hidden|-windowstyle\s+hidden)",
    r"(?i)(?:-nop|-noprofile).*(?:-ep\s+bypass|-executionpolicy\s+bypass)",
]

SUSPICIOUS_PROCESS_PATTERNS = [
    (r"(?i)\bcertutil\b.*(?:-urlcache|-decode)", "Certutil download or decode indicator"),
    (r"(?i)\bmshta\b.*(?:http|javascript:|vbscript:)", "MSHTA remote script execution"),
    (r"(?i)\bregsvr32\b.*(?:/s|/u|/i:http|scrobj\.dll)", "Regsvr32 AppLocker bypass pattern"),
    (r"(?i)\b(?:nc|ncat)\b.*\s-e\s+", "Netcat reverse shell indicator"),
    (r"(?i)/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", "Bash /dev/tcp reverse shell indicator"),
    (r"(?i)\bbash\s+-i\s+>&", "Interactive bash reverse shell indicator"),
    (r"(?i)\bpython[23]?\s+-c\s+.*socket", "Python socket one-liner execution"),
    (r"(?i)\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b", "Remote script piped directly to shell"),
    (r"(?i)\b(?:whoami|nltest|net\s+user|net\s+localgroup|ipconfig|ifconfig)\b", "Host or domain reconnaissance command"),
]

SUSPICIOUS_OUTBOUND_PORTS = {"4444", "1337", "5555", "6666", "9001", "31337", "8081"}
SUSPICIOUS_OUTBOUND_PROCS = {
    "powershell.exe", "powershell", "pwsh", "cmd.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "python", "python3", "bash", "sh", "nc", "ncat", "curl", "wget",
}


def seed_default_rules() -> None:
    """Seed configurable detection rules from rules/default_rules.yaml and Sigma rules from rules/sigma/."""
    base_rules_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "rules")
    rules_path = os.path.join(base_rules_dir, "default_rules.yaml")
    if os.path.exists(rules_path):
        with open(rules_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

        for item in data.get("rules", []):
            existing = DetectionRule.query.filter_by(rule_uid=item["rule_uid"]).first()
            if existing:
                continue
            mitre = get_mitre_technique(item.get("mitre_technique_id")) or {}
            rule = DetectionRule(
                rule_uid=item["rule_uid"],
                name=item["name"],
                description=item["description"],
                severity=item.get("severity", "medium"),
                category=item.get("category", "general"),
                threshold=int(item.get("threshold", 1)),
                window_seconds=int(item.get("window_seconds", 300)),
                mitre_tactic=mitre.get("tactic"),
                mitre_technique_id=mitre.get("id") or item.get("mitre_technique_id"),
                mitre_technique_name=mitre.get("name"),
                mitre_url=mitre.get("url"),
                recommended_actions=json.dumps(item.get("recommended_actions", [])),
                classification_default=item.get("classification_default", "Suspicious Indicator"),
                enabled=bool(item.get("enabled", True)),
                is_sigma=False,
            )
            db.session.add(rule)
        db.session.commit()

    sigma_dir = os.path.join(base_rules_dir, "sigma")
    if os.path.isdir(sigma_dir):
        for fname in sorted(os.listdir(sigma_dir)):
            if not fname.endswith((".yml", ".yaml")):
                continue
            fpath = os.path.join(sigma_dir, fname)
            try:
                with open(fpath, "r", encoding="utf-8") as sf:
                    yaml_text = sf.read()
                doc = yaml.safe_load(yaml_text) or {}
                rule_uid = str(doc.get("id") or "").strip()
                if rule_uid and DetectionRule.query.filter_by(rule_uid=rule_uid).first():
                    continue
                import_sigma_rule(yaml_text)
            except Exception:
                continue


def get_baseline_known_ips(default_csv: str = "127.0.0.1,::1,10.0.0.0/8,192.168.0.0/16") -> list[str]:
    setting = db.session.get(AppSetting, "baseline_known_ips")
    raw = setting.value if setting else default_csv
    return [item.strip() for item in raw.split(",") if item.strip()]


def is_ip_in_baseline(ip_str: str | None, baseline_entries: list[str]) -> bool:
    if not ip_str:
        return True  # No IP present cannot trigger unfamiliar IP
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True
    for entry in baseline_entries:
        try:
            if "/" in entry:
                if ip_obj in ipaddress.ip_network(entry, strict=False):
                    return True
            else:
                if ip_obj == ipaddress.ip_address(entry):
                    return True
        except ValueError:
            continue
    return False


def _event_evidence_item(ev: Event) -> dict:
    return {
        "event_id": ev.id,
        "event_uid": ev.event_uid,
        "timestamp": ev.event_timestamp.isoformat(),
        "hostname": ev.hostname,
        "username": ev.username or "",
        "source_ip": ev.source_ip or "",
        "category": ev.event_category,
        "command_line": ev.command_line or "",
        "raw_snippet": (ev.raw_event or "")[:400],
    }


def _create_or_update_alert(
    rule: DetectionRule,
    event: Event,
    matching_events: list[Event],
    description_override: str | None = None,
    classification_override: str | None = None,
    dedup_by_command: bool = False,
) -> tuple[Alert, bool]:
    """Create a new alert or append evidence to a recent open matching alert to prevent alert floods."""
    cutoff = event.event_timestamp - timedelta(seconds=max(rule.window_seconds, 60))
    query = Alert.query.filter(
        Alert.rule_uid == rule.rule_uid,
        Alert.hostname == event.hostname,
        Alert.status == "new",
        Alert.detection_timestamp >= cutoff,
    )
    if event.username:
        query = query.filter(Alert.username == event.username)
    if event.source_ip:
        query = query.filter(Alert.source_ip == event.source_ip)

    existing = None if dedup_by_command else query.order_by(Alert.detection_timestamp.desc()).first()

    if existing:
        ev_list = existing.evidence_list()
        seen_ids = {item.get("event_id") for item in ev_list}
        for m_ev in matching_events:
            if m_ev.id not in seen_ids:
                ev_list.append(_event_evidence_item(m_ev))
                seen_ids.add(m_ev.id)
        existing.evidence_json = json.dumps(ev_list[-20:])
        existing.detection_timestamp = event.event_timestamp
        if description_override:
            existing.description = description_override
        db.session.commit()
        return existing, False

    ev_list = [_event_evidence_item(m_ev) for m_ev in matching_events[-15:]]
    alert = Alert(
        alert_uid=f"ALT-{uuid.uuid4().hex[:10].upper()}",
        rule_id=rule.id,
        rule_uid=rule.rule_uid,
        rule_name=rule.name,
        description=description_override or rule.description,
        severity=rule.severity,
        classification=classification_override or rule.classification_default,
        hostname=event.hostname,
        username=event.username or "",
        source_ip=event.source_ip or "",
        detection_timestamp=event.event_timestamp,
        threshold_info=f"Threshold: {rule.threshold} event(s) in {rule.window_seconds}s",
        evidence_json=json.dumps(ev_list),
        recommended_actions=rule.recommended_actions,
        mitre_tactic=rule.mitre_tactic,
        mitre_technique_id=rule.mitre_technique_id,
        mitre_technique_name=rule.mitre_technique_name,
        mitre_url=rule.mitre_url,
        status="new",
        is_synthetic=event.is_synthetic,
    )
    db.session.add(alert)
    db.session.commit()
    return alert, True


_SIGMA_PARSE_CACHE: dict[tuple[str, str], dict] = {}


def _eval_sigma_rule(rule: DetectionRule, event: Event) -> bool:
    """Evaluate a basic Sigma-compatible YAML rule against a normalized event."""
    if not rule.sigma_yaml:
        return False
    cache_key = (rule.rule_uid, rule.sigma_yaml)
    selection = _SIGMA_PARSE_CACHE.get(cache_key)
    if selection is None:
        try:
            doc = yaml.safe_load(rule.sigma_yaml) or {}
        except Exception:
            return False
        selection = doc.get("detection", {}).get("selection")
        if not isinstance(selection, dict):
            return False
        _SIGMA_PARSE_CACHE[cache_key] = selection

    haystack_map = {
        "CommandLine": event.command_line or "",
        "command_line": event.command_line or "",
        "Image": event.process_name or "",
        "process_name": event.process_name or "",
        "User": event.username or "",
        "username": event.username or "",
        "EventID": event.source_event_id or "",
        "source_event_id": event.source_event_id or "",
        "event_category": event.event_category or "",
        "raw_event": event.raw_event or "",
    }
    for key, expected in selection.items():
        parts = key.split("|")
        field_name = parts[0]
        mods = set(parts[1:])
        require_all = "all" in mods
        modifier = next((m for m in parts[1:] if m != "all"), "equals")
        actual = str(haystack_map.get(field_name, event.raw_event or ""))
        vals = expected if isinstance(expected, list) else [expected]
        matches = []
        for val in vals:
            sval = str(val)
            if modifier == "contains":
                matches.append(sval.lower() in actual.lower())
            elif modifier == "startswith":
                matches.append(actual.lower().startswith(sval.lower()))
            elif modifier == "endswith":
                matches.append(actual.lower().endswith(sval.lower()))
            else:
                matches.append(actual.lower() == sval.lower())
        ok = all(matches) if require_all else any(matches)
        if not ok:
            return False
    return True


def import_sigma_rule(sigma_yaml_text: str) -> DetectionRule:
    """Parse and register a Sigma YAML detection rule."""
    doc = yaml.safe_load(sigma_yaml_text)
    if not isinstance(doc, dict) or "title" not in doc or "detection" not in doc:
        raise ValueError("Invalid Sigma YAML: requires 'title' and 'detection' keys.")

    rule_uid = str(doc.get("id") or f"SIGMA-{uuid.uuid4().hex[:8].upper()}")[:64]
    level = str(doc.get("level", "medium")).lower()
    if level not in {"critical", "high", "medium", "low"}:
        level = "medium"

    mitre_tid = None
    for tag in doc.get("tags", []) or []:
        m = re.search(r"attack\.(t\d{4}(?:\.\d{3})?)", str(tag), re.I)
        if m:
            mitre_tid = m.group(1).upper()
            break
    mitre = get_mitre_technique(mitre_tid) or {}

    existing = DetectionRule.query.filter_by(rule_uid=rule_uid).first()
    if existing:
        existing.name = doc["title"][:160]
        existing.description = str(doc.get("description") or doc["title"])
        existing.severity = level
        existing.sigma_yaml = sigma_yaml_text
        existing.is_sigma = True
        existing.enabled = True
        db.session.commit()
        return existing

    rule = DetectionRule(
        rule_uid=rule_uid,
        name=doc["title"][:160],
        description=str(doc.get("description") or doc["title"]),
        severity=level,
        category="sigma_custom",
        threshold=1,
        window_seconds=300,
        mitre_tactic=mitre.get("tactic"),
        mitre_technique_id=mitre.get("id") or mitre_tid,
        mitre_technique_name=mitre.get("name"),
        mitre_url=mitre.get("url"),
        recommended_actions=json.dumps([
            "Review the matched Sigma rule fields and raw event payload.",
            "Verify whether the activity is authorized on the affected host.",
        ]),
        classification_default="Suspicious Indicator",
        enabled=True,
        is_sigma=True,
        sigma_yaml=sigma_yaml_text,
    )
    db.session.add(rule)
    db.session.commit()
    return rule


def evaluate_event(event: Event) -> list[Alert]:
    """Evaluate all enabled detection rules against a newly persisted Event. Returns triggered Alerts."""
    rules = DetectionRule.query.filter_by(enabled=True).all()
    rules_by_uid = {r.rule_uid: r for r in rules}
    triggered_alerts: list[Alert] = []
    baseline_ips = get_baseline_known_ips()

    ev_ts = event.event_timestamp
    if ev_ts.tzinfo is None:
        from datetime import timezone
        ev_ts = ev_ts.replace(tzinfo=timezone.utc)

    is_auth_fail = event.event_category in {"auth_failure", "ssh_auth_failure"} or event.source_event_id == "4625"
    is_auth_ok = event.event_category in {"auth_success", "remote_login"} or event.source_event_id == "4624"

    # AT-001: Repeated Failed Authentication Attempts
    if is_auth_fail and "AT-001" in rules_by_uid:
        rule = rules_by_uid["AT-001"]
        win_start = ev_ts - timedelta(seconds=rule.window_seconds)
        q = Event.query.filter(
            Event.hostname == event.hostname,
            Event.event_timestamp >= win_start,
            Event.event_timestamp <= ev_ts,
            Event.event_category.in_(["auth_failure", "ssh_auth_failure"]),
        )
        if event.username:
            q = q.filter(Event.username == event.username)
        matches = q.order_by(Event.event_timestamp.asc()).all()
        if len(matches) >= rule.threshold:
            desc = (
                f"Detected {len(matches)} failed authentication attempts on {event.hostname}"
                + (f" for user '{event.username}'" if event.username else "")
                + f" within {rule.window_seconds}s."
            )
            alert, _ = _create_or_update_alert(rule, event, matches, description_override=desc)
            triggered_alerts.append(alert)

    # AT-002: Possible Brute-Force Login Activity
    if is_auth_fail and "AT-002" in rules_by_uid:
        rule = rules_by_uid["AT-002"]
        win_start = ev_ts - timedelta(seconds=rule.window_seconds)
        q = Event.query.filter(
            Event.event_timestamp >= win_start,
            Event.event_timestamp <= ev_ts,
            Event.event_category.in_(["auth_failure", "ssh_auth_failure"]),
        )
        if event.source_ip:
            q = q.filter(Event.source_ip == event.source_ip)
        else:
            q = q.filter(Event.hostname == event.hostname)
        matches = q.order_by(Event.event_timestamp.asc()).all()
        if len(matches) >= rule.threshold:
            desc = (
                f"Possible brute-force activity: {len(matches)} failed logins "
                + (f"from source IP {event.source_ip} " if event.source_ip else f"on host {event.hostname} ")
                + f"within {rule.window_seconds}s."
            )
            alert, _ = _create_or_update_alert(rule, event, matches, description_override=desc)
            triggered_alerts.append(alert)

    # AT-011: Linux SSH Authentication Failures
    if (event.event_category == "ssh_auth_failure" or (event.os_type == "linux" and is_auth_fail)) and "AT-011" in rules_by_uid:
        rule = rules_by_uid["AT-011"]
        win_start = ev_ts - timedelta(seconds=rule.window_seconds)
        q = Event.query.filter(
            Event.hostname == event.hostname,
            Event.event_timestamp >= win_start,
            Event.event_timestamp <= ev_ts,
            Event.event_category == "ssh_auth_failure",
        )
        matches = q.order_by(Event.event_timestamp.asc()).all()
        if len(matches) >= rule.threshold:
            desc = (
                f"Linux SSH authentication failure burst: {len(matches)} sshd failures on {event.hostname}"
                + (f" from {event.source_ip}" if event.source_ip else "")
                + "."
            )
            alert, _ = _create_or_update_alert(rule, event, matches, description_override=desc)
            triggered_alerts.append(alert)

    # AT-003: Successful Authentication After Multiple Failed Attempts
    if is_auth_ok and "AT-003" in rules_by_uid:
        rule = rules_by_uid["AT-003"]
        win_start = ev_ts - timedelta(seconds=rule.window_seconds)
        q = Event.query.filter(
            Event.hostname == event.hostname,
            Event.event_timestamp >= win_start,
            Event.event_timestamp <= ev_ts,
            Event.event_category.in_(["auth_failure", "ssh_auth_failure"]),
        )
        if event.username and event.source_ip:
            q = q.filter((Event.username == event.username) | (Event.source_ip == event.source_ip))
        elif event.username:
            q = q.filter(Event.username == event.username)
        elif event.source_ip:
            q = q.filter(Event.source_ip == event.source_ip)

        prior_failures = q.order_by(Event.event_timestamp.asc()).all()
        if len(prior_failures) >= rule.threshold:
            desc = (
                f"Successful authentication for user '{event.username or 'unknown'}' on {event.hostname} "
                f"after {len(prior_failures)} failed attempts in the preceding {rule.window_seconds}s."
            )
            alert, _ = _create_or_update_alert(
                rule, event, prior_failures + [event], description_override=desc, dedup_by_command=True
            )
            triggered_alerts.append(alert)

    # AT-004: Suspicious Login From Unfamiliar IP
    if is_auth_ok and event.source_ip and "AT-004" in rules_by_uid:
        rule = rules_by_uid["AT-004"]
        if not is_ip_in_baseline(event.source_ip, baseline_ips):
            desc = (
                f"Login for '{event.username or 'unknown'}' on {event.hostname} from non-baseline IP {event.source_ip}."
            )
            alert, _ = _create_or_update_alert(rule, event, [event], description_override=desc)
            triggered_alerts.append(alert)

    # AT-005: New Account Creation
    if (
        event.event_category == "account_creation"
        or event.source_event_id == "4720"
        or "useradd" in (event.command_line or "").lower()
    ) and "AT-005" in rules_by_uid:
        rule = rules_by_uid["AT-005"]
        desc = f"New user account created on {event.hostname} (account/subject: '{event.username or 'unknown'}')."
        alert, _ = _create_or_update_alert(rule, event, [event], description_override=desc, dedup_by_command=True)
        triggered_alerts.append(alert)

    # AT-006: Privileged Group Membership Change
    if (
        event.event_category == "privilege_group_change"
        or event.source_event_id in {"4728", "4732", "4756"}
    ) and "AT-006" in rules_by_uid:
        rule = rules_by_uid["AT-006"]
        desc = f"Privileged group membership modified on {event.hostname} involving '{event.username or 'unknown'}'."
        alert, _ = _create_or_update_alert(rule, event, [event], description_override=desc, dedup_by_command=True)
        triggered_alerts.append(alert)

    # AT-007: Unusual Privilege Escalation Indicator
    if "AT-007" in rules_by_uid:
        rule = rules_by_uid["AT-007"]
        uname = (event.username or "").lower()
        is_system_account = uname in {"system", "local service", "network service", ""} or uname.endswith("$")
        is_priv_esc = (event.event_category == "privilege_escalation" and not (event.source_event_id == "4672" and is_system_account))
        if is_priv_esc:
            desc = f"Privilege escalation indicator observed on {event.hostname} for '{event.username or 'unknown'}'."
            alert, _ = _create_or_update_alert(rule, event, [event], description_override=desc, dedup_by_command=True)
            triggered_alerts.append(alert)

    # AT-008: Suspicious PowerShell Command-Line Indicator
    if "AT-008" in rules_by_uid:
        rule = rules_by_uid["AT-008"]
        cmd = event.command_line or ""
        proc = (event.process_name or "").lower()
        raw = event.raw_event or ""
        check_text = f"{cmd} {raw if 'powershell' in proc or 'powershell' in cmd.lower() else ''}"
        if ("powershell" in proc or "powershell" in cmd.lower() or "pwsh" in proc) and any(
            re.search(pat, check_text) for pat in POWERSHELL_PATTERNS
        ):
            desc = f"Suspicious PowerShell command line detected on {event.hostname}: {cmd[:140]}"
            alert, _ = _create_or_update_alert(rule, event, [event], description_override=desc, dedup_by_command=True)
            triggered_alerts.append(alert)

    # AT-009: Suspicious Process Execution Pattern
    if "AT-009" in rules_by_uid:
        rule = rules_by_uid["AT-009"]
        cmd = event.command_line or ""
        if cmd:
            matched_reasons = [label for pat, label in SUSPICIOUS_PROCESS_PATTERNS if re.search(pat, cmd)]
            if matched_reasons:
                desc = f"{matched_reasons[0]} on {event.hostname}: {cmd[:140]}"
                alert, _ = _create_or_update_alert(rule, event, [event], description_override=desc, dedup_by_command=True)
                triggered_alerts.append(alert)

    # AT-010: New or Unusual Service Creation
    if (
        event.event_category == "service_creation"
        or event.source_event_id in {"7045", "4697"}
    ) and "AT-010" in rules_by_uid:
        rule = rules_by_uid["AT-010"]
        desc = f"New or unusual service installation/creation detected on {event.hostname}."
        alert, _ = _create_or_update_alert(rule, event, [event], description_override=desc, dedup_by_command=True)
        triggered_alerts.append(alert)

    # AT-012: Unexpected Remote Login Pattern
    if "AT-012" in rules_by_uid:
        rule = rules_by_uid["AT-012"]
        meta = event.meta_dict()
        logon_type = str(meta.get("LogonType") or meta.get("logon_type") or "")
        is_unexpected_remote = (
            event.event_category == "remote_login"
            or logon_type == "10"
            or (event.event_category == "auth_success" and (event.username or "").lower() == "root" and bool(event.source_ip))
        )
        if is_unexpected_remote:
            desc = (
                f"Remote login activity on {event.hostname} for user '{event.username or 'unknown'}'"
                + (f" from {event.source_ip}" if event.source_ip else "")
                + "."
            )
            alert, _ = _create_or_update_alert(rule, event, [event], description_override=desc, dedup_by_command=True)
            triggered_alerts.append(alert)

    # AT-013: Potential Suspicious Outbound Connection
    if "AT-013" in rules_by_uid and event.event_category == "network_connection":
        rule = rules_by_uid["AT-013"]
        meta = event.meta_dict()
        dport = str(meta.get("DestinationPort") or meta.get("destination_port") or "")
        proc_base = os.path.basename((event.process_name or "").replace("\\", "/")).lower()
        dst_ip = event.destination_ip or ""
        is_suspicious_port = dport in SUSPICIOUS_OUTBOUND_PORTS
        is_suspicious_proc_conn = proc_base in SUSPICIOUS_OUTBOUND_PROCS and bool(dst_ip) and not is_ip_in_baseline(dst_ip, baseline_ips)
        if is_suspicious_port or is_suspicious_proc_conn:
            desc = (
                f"Suspicious outbound connection on {event.hostname} from '{proc_base or 'process'}' "
                f"to {dst_ip or 'remote host'}:{dport or '?'}."
            )
            alert, _ = _create_or_update_alert(rule, event, [event], description_override=desc, dedup_by_command=True)
            triggered_alerts.append(alert)

    # Custom Sigma Rules
    for rule in rules:
        if rule.is_sigma and _eval_sigma_rule(rule, event):
            alert, _ = _create_or_update_alert(rule, event, [event], dedup_by_command=True)
            triggered_alerts.append(alert)

    return triggered_alerts
