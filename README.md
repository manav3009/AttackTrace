# ATTACKTRACE – Real-Time Cyber Attack Reconstruction & SOC Investigation Platform

**AttackTrace** is a practical, full-stack Security Operations Center (SOC) platform built with **Python, Flask, Flask-SocketIO, SQLAlchemy (SQLite / PostgreSQL), Bootstrap 5, Chart.js, and Cytoscape.js**.

It continuously collects live security logs from connected Windows and Linux machines, normalizes heterogeneous log formats, evaluates configurable & Sigma-compatible detection rules mapped to **MITRE ATT&CK**, correlates multi-stage alerts into incidents, reconstructs chronological attack timelines, and pushes live updates to connected browsers over WebSockets.

---

## Key Features

- **Open-Access SOC Mode (Configurable Auth):** Runs in open-access mode by default (`AUTH_REQUIRED=false`) so any authorized lab/team member can open the dashboard directly, or switch `AUTH_REQUIRED=true` in `.env` to enforce first-time admin setup, PBKDF2-SHA256 login, and session protection.
- **Real-Time Endpoint Collectors:**
  - **Windows Collector** ([windows_collector.py](collectors/windows_collector.py)): Reads configured Windows Event Log channels (`Security`, `Microsoft-Windows-Sysmon/Operational`, `System`) via PowerShell `Get-WinEvent`, tracks `RecordId` bookmarks, handles log clearing, retries with offline buffering, and sends heartbeats.
  - **Linux Collector** ([linux_collector.py](collectors/linux_collector.py)): Tails `/var/log/auth.log`, `/var/log/secure`, `/var/log/syslog`, or `systemd journald` with inode + byte-offset tracking to survive log rotation without duplicates.
  - **1-Click PC Onboarding & Browser Live Watcher:** Visitors can upload `.json`, `.csv`, `.log`, or `.txt` files, live-tail a local log file directly from Chrome/Edge, or download a pre-configured `attacktrace_connect_windows.bat` / `attacktrace_connect_linux.sh` launcher.
- **Event Normalization & Deduplication:** Converts Windows Security/Sysmon, Linux syslog/sshd/sudo, JSON/NDJSON, and CSV records into a unified schema while preserving original raw log evidence and preventing duplicates via deterministic `event_uid` hashes.
- **Detection Engine (30 Active Rules: 13 Built-In + 17 Sigma YAML):**
  - `AT-001` Repeated Failed Authentication Attempts (`T1110.001`)
  - `AT-002` Possible Brute-Force Login Activity (`T1110`)
  - `AT-003` Successful Authentication After Multiple Failed Attempts (`T1078`)
  - `AT-004` Suspicious Login From Unfamiliar IP (`T1078`)
  - `AT-005` New Account Creation (`T1136`)
  - `AT-006` Privileged Group Membership Change (`T1098`)
  - `AT-007` Unusual Privilege Escalation Indicator (`T1548`)
  - `AT-008` Suspicious PowerShell Command-Line Indicator (`T1059.001`)
  - `AT-009` Suspicious Process Execution Pattern (`T1059`)
  - `AT-010` New or Unusual Service Creation (`T1543`)
  - `AT-011` Linux SSH Authentication Failures (`T1110.001`)
  - `AT-012` Unexpected Remote Login Pattern (`T1021`)
  - `AT-013` Potential Suspicious Outbound Connection (`T1071`)
  - Custom **Sigma YAML** rule pack (`rules/sigma/`, 17 rules covering credential dumping, shadow copy deletion, scheduled tasks, crontab, registry run keys, PsExec, WMIC, Defender tampering, firewall disable, and payload staging) plus live YAML import via **Settings**.

---

## Measured Performance & Benchmark (`benchmark.py`)

Run `python benchmark.py` to reproduce local ingestion, detection, and correlation metrics on a 500-event mixed Windows/Linux batch:
- **Active Detection Rules:** **30** (`13` built-in Python rules + `17` Sigma YAML rules)
- **Measured Throughput:** **90.3 events/sec** (500 events ingested, 100 alerts triggered, 2 incidents correlated in 5.54s)
- **Average Processing Latency:** **11.08 ms/event** (normalize + deduplicate + 30-rule evaluation + correlation)
- **Event Correlation & Attack Reconstruction:** Groups related events/alerts sharing hosts, users, or source IPs into incidents, separating **OBSERVED** evidence from **INFERRED** contextual links, rendered in both a chronological timeline and an interactive **Cytoscape.js** relationship graph.
- **Threat Intel, Reporting & Lab Simulator:** Optional **AbuseIPDB** and **VirusTotal** enrichment, downloadable **PDF** (`fpdf2`) and **JSON** incident reports, and a controlled synthetic attack simulator clearly tagged `SYNTHETIC`.

---

## Project Structure

```
AttackTrace/
├── app.py                        # Local development server entry point (Socket.IO)
├── wsgi.py                       # Production WSGI entry point
├── Procfile / render.yaml        # Render deployment configuration (PostgreSQL + gthread WebSockets)
├── requirements.txt              # Python dependencies
├── .env.example                  # Environment variable template
├── attacktrace/
│   ├── __init__.py               # Flask app factory, ProxyFix, DB initialization
│   ├── config.py                 # Local SQLite & production PostgreSQL configuration
│   ├── extensions.py             # SQLAlchemy, SocketIO, CSRFProtect, Limiter
│   ├── models.py                 # Database schema & indexes
│   ├── auth.py                   # Password hashing, open/auth mode, session & audit logging
│   ├── normalizer.py             # Windows Event, Sysmon, Linux auth/syslog, JSON, CSV parsers
│   ├── detection.py              # 13 configurable detection rules + Sigma YAML rule engine
│   ├── correlation.py            # Multi-stage incident correlation & Cytoscape graph builder
│   ├── mitre_data.py             # MITRE ATT&CK techniques & official documentation links
│   ├── threat_intel.py           # Optional AbuseIPDB & VirusTotal enrichment with caching
│   ├── reporting.py              # Downloadable PDF & JSON incident reports
│   ├── pipeline.py               # Normalize -> Deduplicate -> Persist -> Detect -> Correlate -> Emit
│   ├── synthetic.py              # Controlled synthetic scenario generator (tagged is_synthetic)
│   ├── api.py                    # Collector ingestion APIs, browser stream & SOC REST APIs
│   └── views.py                  # Web UI routes, 1-click launchers & Socket.IO handlers
├── collectors/
│   ├── windows_collector.py      # Standalone Windows Event Log & Sysmon collector
│   ├── linux_collector.py        # Standalone Linux auth.log/secure/syslog/journald collector
│   └── collector_config.example.json
├── rules/default_rules.yaml      # Default configurable rule definitions
├── sample_data/                  # Sample Windows JSON, Linux auth.log, and CSV files
├── static/                       # Dark SOC CSS, Socket.IO JS & local vendor bundles
├── templates/                    # Bootstrap 5 Jinja2 templates for all SOC pages
└── tests/                        # Automated pytest suite
```

---

## Quick Start (Local Development)

### 1. Create Virtual Environment & Install Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
*(On Linux/macOS: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt`)*

### 2. Configure Environment (Optional)
Copy `.env.example` to `.env`:
```powershell
Copy-Item .env.example .env
```
By default, AttackTrace persists all events, alerts, incidents, and audit logs to SQLite (`instance/attacktrace.db`) and opens directly without a login screen (`AUTH_REQUIRED=false`). Set `AUTH_REQUIRED=true` in `.env` if you want mandatory administrator login.

### 3. Run the Application
```powershell
python app.py
```
Open **`http://127.0.0.1:5000`** in your browser.

---

## Connecting Endpoints & Streaming Logs

1. Open **Connect PC & Upload** (`/sources`) in the dashboard:
   - **Upload Log File:** Upload `.json`, `.csv`, `.log`, or `.txt` files (sample logs are in `sample_data/`).
   - **Watch a Log File Live (Browser):** Pick a local `.log`/`.txt` file in Chrome/Edge to stream newly appended lines every 2 seconds.
   - **Stream Live OS Event Logs (1-Click):** Download `attacktrace_connect_windows.bat` or `attacktrace_connect_linux.sh`, or generate a copy-paste 1-liner with your server URL and per-agent token pre-configured.
2. Or run the standalone collectors directly:
   ```powershell
   python collectors/windows_collector.py --server "http://127.0.0.1:5000" --token "YOUR_AGENT_TOKEN" --channels System Security
   ```
   ```bash
   python3 collectors/linux_collector.py --server "https://your-attacktrace-server" --token "YOUR_AGENT_TOKEN" --files /var/log/auth.log /var/log/syslog
   ```

---

## Running Automated Tests

```powershell
pytest -v
```
Tests verify authentication & open-access mode, log normalization, deduplication, agent token authentication, detection rules, Sigma YAML import, correlation, timeline/graph generation, PDF/JSON reports, Linux collector file rotation, and live Socket.IO broadcasts.

---

## Cloud Deployment (Render + PostgreSQL)

1. Connect this repository to Render using `render.yaml` (or create a Python Web Service + PostgreSQL database).
2. Start command:
   ```
   gunicorn --worker-class gthread -w 1 --threads 16 --timeout 120 --bind 0.0.0.0:$PORT wsgi:app
   ```
3. Set environment variables: `FLASK_ENV=production`, `SECRET_KEY`, `DATABASE_URL` (PostgreSQL URL), `SESSION_COOKIE_SECURE=true`, `PREFERRED_URL_SCHEME=https`, and `AUTH_REQUIRED=true` for public deployments.
