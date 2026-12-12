"""Event normalization engine for Windows Security/Sysmon, Linux auth/syslog/journald, JSON, and CSV logs."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from datetime import datetime, timezone
from typing import Any

from attacktrace.models import utcnow

# Regex patterns for Linux syslog / auth.log / secure lines
SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SSH_FAIL_USER_RE = re.compile(r"Failed\s+\S+\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)", re.I)
SSH_SUCCESS_RE = re.compile(r"Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)", re.I)
SUDO_RE = re.compile(r"(?P<user>\S+)\s*:\s*.*?(?:USER=(?P<target>\S+)\s*;\s*)?COMMAND=(?P<cmd>.+)$", re.I)
USERADD_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+)", re.I)
USERMOD_GROUP_RE = re.compile(r"add\s+'?(?P<user>[^'\s]+)'?\s+to\s+(?:shadow\s+)?group\s+'?(?P<group>[^'\s]+)'?", re.I)
SU_RE = re.compile(r"Successful su for\s+(?P<target>\S+)\s+by\s+(?P<user>\S+)", re.I)


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO-8601, Windows /Date(...)/, epoch, or syslog timestamps into UTC datetime."""
    now = utcnow()
    if value is None or value == "":
        return now
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        ts_val = float(value)
        if ts_val > 1e12:
            ts_val /= 1000.0
        return datetime.fromtimestamp(ts_val, tz=timezone.utc)

    s = str(value).strip()
    if not s:
        return now

    # Windows JSON /Date(1700000000000)/
    m_ms = re.match(r"^/Date\((\d+)\)/$", s)
    if m_ms:
        return datetime.fromtimestamp(int(m_ms.group(1)) / 1000.0, tz=timezone.utc)

    # ISO-8601
    try:
        iso_s = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    # Common date formats
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    # Syslog "Dec 11 09:15:22" (no year)
    try:
        parsed = datetime.strptime(f"{now.year} {s}", "%Y %b %d %H:%M:%S")
        return parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    return now


def compute_event_uid(payload: dict, raw_str: str) -> str:
    """Compute a deterministic unique event ID for deduplication."""
    explicit = payload.get("event_uid") or payload.get("RecordId") or payload.get("record_id")
    host = str(payload.get("hostname") or payload.get("Computer") or payload.get("host") or "unknown")
    source = str(payload.get("collector_source") or payload.get("source") or "unknown")
    if explicit and str(payload.get("event_uid", "")).strip():
        return str(payload["event_uid"])[:128]
    if payload.get("RecordId") is not None:
        base = f"{host}|{source}|rec:{payload.get('RecordId')}|{payload.get('event_timestamp') or payload.get('TimeCreated') or ''}"
    else:
        base = f"{host}|{source}|{raw_str}"
    return hashlib.sha256(base.encode("utf-8", errors="replace")).hexdigest()[:48]


def _classify_windows_event(event_id: str, msg: str, cmd: str, meta: dict) -> tuple[str, str]:
    """Return (event_category, severity) for Windows Security & Sysmon Event IDs."""
    eid = str(event_id).strip()
    lower_msg = (msg or "").lower()
    lower_cmd = (cmd or "").lower()

    if eid == "4625":
        return "auth_failure", "medium"
    if eid == "4624":
        logon_type = str(meta.get("LogonType") or meta.get("logon_type") or "")
        if logon_type == "10":
            return "remote_login", "medium"
        return "auth_success", "info"
    if eid == "4720":
        return "account_creation", "medium"
    if eid in {"4728", "4732", "4756"}:
        return "privilege_group_change", "high"
    if eid == "4672":
        return "privilege_escalation", "low"
    if eid in {"7045", "4697"}:
        return "service_creation", "high"
    if eid in {"1", "4688"}:
        if "powershell" in lower_cmd or "powershell" in (meta.get("Image", "").lower()):
            return "process_execution", "medium"
        return "process_execution", "info"
    if eid == "3":
        return "network_connection", "info"
    if "powershell" in lower_msg:
        return "process_execution", "medium"
    return "system_event", "info"


def normalize_syslog_line(
    line: str,
    default_hostname: str = "linux-host",
    collector_source: str = "linux_syslog",
    is_synthetic: bool = False,
) -> dict | None:
    """Parse a raw Linux auth.log / secure / syslog line into a common normalized dict."""
    text = (line or "").strip()
    if not text:
        return None

    m = SYSLOG_RE.match(text)
    if m:
        ts = parse_timestamp(m.group("ts"))
        hostname = m.group("host")
        process = m.group("proc")
        msg = m.group("msg")
    else:
        ts = utcnow()
        hostname = default_hostname
        process = "syslog"
        msg = text

    username = ""
    source_ip = ""
    category = "system_event"
    severity = "info"
    command_line = ""
    source_event_id = process

    m_fail = SSH_FAIL_USER_RE.search(msg)
    m_ok = SSH_SUCCESS_RE.search(msg)
    m_sudo = SUDO_RE.search(msg)
    m_uadd = USERADD_RE.search(msg)
    m_ugroup = USERMOD_GROUP_RE.search(msg)
    m_su = SU_RE.search(msg)

    if m_fail:
        username = m_fail.group("user")
        source_ip = m_fail.group("ip")
        category = "ssh_auth_failure"
        severity = "medium"
        source_event_id = "sshd_failed"
    elif m_ok:
        username = m_ok.group("user")
        source_ip = m_ok.group("ip")
        category = "auth_success"
        severity = "info"
        source_event_id = "sshd_accepted"
    elif "authentication failure" in msg.lower() or "failed password" in msg.lower():
        category = "auth_failure"
        severity = "medium"
        ip_m = IP_RE.search(msg)
        if ip_m:
            source_ip = ip_m.group(0)
        u_m = re.search(r"user=(\S+)", msg)
        if u_m:
            username = u_m.group(1)
    elif m_sudo:
        username = m_sudo.group("user")
        command_line = m_sudo.group("cmd").strip()
        target = (m_sudo.group("target") or "root").strip()
        category = "privilege_escalation" if target == "root" else "process_execution"
        severity = "medium" if target == "root" else "info"
        source_event_id = "sudo"
    elif m_su:
        username = m_su.group("user")
        category = "privilege_escalation"
        severity = "medium"
        source_event_id = "su"
    elif m_uadd:
        username = m_uadd.group("user")
        category = "account_creation"
        severity = "medium"
        source_event_id = "useradd"
    elif m_ugroup:
        username = m_ugroup.group("user")
        group = m_ugroup.group("group").lower()
        if group in {"sudo", "wheel", "admin", "adm", "root", "docker"}:
            category = "privilege_group_change"
            severity = "high"
        else:
            category = "account_modification"
            severity = "low"
        source_event_id = "usermod"
    elif "systemd" in process.lower() and ("started" in msg.lower() or "created" in msg.lower() or "enabled" in msg.lower()) and ".service" in msg.lower():
        category = "service_creation"
        severity = "medium"
        source_event_id = "systemd"

    if not source_ip:
        ip_m = IP_RE.search(msg)
        if ip_m:
            source_ip = ip_m.group(0)

    normalized = {
        "event_timestamp": ts,
        "received_timestamp": utcnow(),
        "hostname": hostname[:255],
        "os_type": "linux",
        "username": username[:128],
        "source_ip": source_ip[:64],
        "destination_ip": "",
        "event_category": category,
        "source_event_id": str(source_event_id)[:64],
        "process_name": process[:255],
        "command_line": command_line,
        "severity": severity,
        "raw_event": text,
        "collector_source": collector_source,
        "is_synthetic": is_synthetic,
        "parsed_meta": {"message": msg},
    }
    normalized["event_uid"] = compute_event_uid(normalized, text)
    return normalized


def normalize_event(
    record: Any,
    default_hostname: str = "unknown-host",
    default_os: str = "unknown",
    default_source: str = "api_ingest",
    is_synthetic: bool = False,
) -> dict | None:
    """Normalize a dict, JSON string, or raw syslog line into the common AttackTrace event dict."""
    if record is None:
        return None

    if isinstance(record, str):
        stripped = record.strip()
        if not stripped:
            return None
        if stripped.startswith("{"):
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                return normalize_syslog_line(
                    stripped,
                    default_hostname=default_hostname,
                    collector_source=default_source,
                    is_synthetic=is_synthetic,
                )
        else:
            return normalize_syslog_line(
                stripped,
                default_hostname=default_hostname,
                collector_source=default_source,
                is_synthetic=is_synthetic,
            )

    if not isinstance(record, dict):
        return None

    # If record is a wrapped raw syslog line
    if "raw_line" in record and len(record) <= 4:
        return normalize_syslog_line(
            str(record["raw_line"]),
            default_hostname=str(record.get("hostname") or default_hostname),
            collector_source=str(record.get("collector_source") or default_source),
            is_synthetic=bool(record.get("is_synthetic", is_synthetic)),
        )

    raw_str = record.get("raw_event")
    if not raw_str:
        try:
            raw_str = json.dumps(record, default=str, ensure_ascii=False)
        except Exception:
            raw_str = str(record)
    elif not isinstance(raw_str, str):
        raw_str = json.dumps(raw_str, default=str, ensure_ascii=False)

    hostname = str(
        record.get("hostname")
        or record.get("host")
        or record.get("Computer")
        or record.get("MachineName")
        or default_hostname
    ).strip()[:255] or "unknown-host"

    os_type = str(record.get("os_type") or record.get("os") or default_os).strip().lower()[:32]
    if os_type not in {"windows", "linux", "macos", "unknown"}:
        if "win" in os_type:
            os_type = "windows"
        elif "lin" in os_type or "ubuntu" in os_type or "debian" in os_type or "centos" in os_type or "rhel" in os_type:
            os_type = "linux"
        else:
            os_type = "unknown"

    ts = parse_timestamp(
        record.get("event_timestamp")
        or record.get("timestamp")
        or record.get("TimeCreated")
        or record.get("@timestamp")
        or record.get("time")
    )

    username = str(
        record.get("username")
        or record.get("user")
        or record.get("TargetUserName")
        or record.get("SubjectUserName")
        or ""
    ).strip()[:128]

    source_ip = str(
        record.get("source_ip")
        or record.get("src_ip")
        or record.get("IpAddress")
        or record.get("SourceIp")
        or record.get("client_ip")
        or ""
    ).strip()[:64]
    if source_ip in {"-", "::", "N/A", "null", "None"}:
        source_ip = ""

    destination_ip = str(
        record.get("destination_ip")
        or record.get("dst_ip")
        or record.get("DestinationIp")
        or ""
    ).strip()[:64]

    source_event_id = str(
        record.get("source_event_id")
        or record.get("event_id")
        or record.get("EventID")
        or record.get("Id")
        or ""
    ).strip()[:64]

    process_name = str(
        record.get("process_name")
        or record.get("process")
        or record.get("Image")
        or record.get("NewProcessName")
        or record.get("ProviderName")
        or ""
    ).strip()[:255]

    command_line = str(
        record.get("command_line")
        or record.get("CommandLine")
        or record.get("cmdline")
        or ""
    ).strip()

    meta = record.get("meta") if isinstance(record.get("meta"), dict) else {}
    for k in ("LogonType", "logon_type", "DestinationPort", "destination_port", "TargetGroup", "GroupName", "ServiceName", "ParentImage", "Message", "RecordId"):
        if k in record and k not in meta:
            meta[k] = record[k]

    category = str(record.get("event_category") or record.get("category") or "").strip().lower()
    severity = str(record.get("severity") or "").strip().lower()

    msg_text = str(record.get("message") or record.get("Message") or meta.get("Message") or "")

    # Auto-infer category/severity if missing
    if not category or not severity:
        if os_type == "windows" or source_event_id in {"4624", "4625", "4720", "4728", "4732", "4756", "4672", "7045", "4697", "1", "3", "4688"}:
            inferred_cat, inferred_sev = _classify_windows_event(source_event_id, msg_text, command_line, meta)
            category = category or inferred_cat
            severity = severity or inferred_sev
        else:
            category = category or "system_event"
            severity = severity or "info"

    if severity not in {"critical", "high", "medium", "low", "info"}:
        severity = "info"

    collector_source = str(record.get("collector_source") or record.get("source") or default_source).strip()[:128]
    synthetic_flag = bool(record.get("is_synthetic", is_synthetic))

    normalized = {
        "event_timestamp": ts,
        "received_timestamp": utcnow(),
        "hostname": hostname,
        "os_type": os_type,
        "username": username,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "event_category": category[:64],
        "source_event_id": source_event_id,
        "process_name": process_name,
        "command_line": command_line,
        "severity": severity,
        "raw_event": raw_str,
        "collector_source": collector_source,
        "is_synthetic": synthetic_flag,
        "parsed_meta": meta,
    }
    normalized["event_uid"] = compute_event_uid(
        {**record, "hostname": hostname, "collector_source": collector_source, "event_timestamp": ts.isoformat()},
        raw_str,
    )
    return normalized


def parse_uploaded_file(filename: str, content_bytes: bytes) -> list[dict]:
    """Parse JSON, NDJSON, CSV, or raw syslog/auth.log file bytes safely without executing anything."""
    text = content_bytes.decode("utf-8", errors="replace")
    lower_name = filename.lower()
    records: list[dict] = []

    if lower_name.endswith(".json"):
        stripped = text.strip()
        if not stripped:
            return []
        try:
            data = json.loads(stripped)
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict) and isinstance(data.get("events"), list):
                items = data["events"]
            elif isinstance(data, dict):
                items = [data]
            else:
                items = []
        except json.JSONDecodeError:
            # Try NDJSON (one JSON object per line)
            items = []
            for line in stripped.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        for item in items:
            norm = normalize_event(item, default_source=f"upload:{filename}")
            if norm:
                records.append(norm)
        return records

    if lower_name.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            norm = normalize_event(dict(row), default_source=f"upload:{filename}")
            if norm:
                records.append(norm)
        return records

    # .log / .txt syslog lines or JSON lines
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        norm = normalize_event(line, default_source=f"upload:{filename}")
        if norm:
            records.append(norm)
    return records
