#!/usr/bin/env python3
"""AttackTrace Windows Endpoint Collector.

Operates independently of the browser to read explicitly configured Windows Event Logs
(Security and Microsoft-Windows-Sysmon/Operational) via PowerShell Get-WinEvent,
tracks RecordId bookmarks to avoid duplicate transmission, handles log clearing/rotation,
buffers locally on temporary network failures, and forwards events over authenticated HTTPS.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import requests

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AttackTrace-WinCollector] %(levelname)s: %(message)s",
)
logger = logging.getLogger("attacktrace.win_collector")

DEFAULT_CHANNELS = [
    "Security",
    "Microsoft-Windows-Sysmon/Operational",
    "System",
]


class WindowsCollector:
    def __init__(self, config: dict[str, Any]):
        self.server_url = config["server_url"].rstrip("/")
        self.agent_token = config["agent_token"]
        self.hostname = config.get("hostname") or socket.gethostname()
        self.channels = config.get("channels") or ["Security", "Microsoft-Windows-Sysmon/Operational"]
        self.poll_interval = int(config.get("poll_interval_seconds", 5))
        self.heartbeat_interval = int(config.get("heartbeat_interval_seconds", 30))
        self.verify_tls = bool(config.get("verify_tls", True))
        self.batch_size = int(config.get("batch_size", 50))
        self.state_path = Path(config.get("state_file", "attacktrace_win_state.json"))
        self.queue_path = Path(config.get("queue_file", "attacktrace_win_queue.jsonl"))
        self.state = self._load_state()
        self.stop_event = threading.Event()
        self.session = requests.Session()
        self.session.headers.update({
            "X-Agent-Token": self.agent_token,
            "Content-Type": "application/json",
            "User-Agent": "AttackTrace-WindowsCollector/1.0",
        })

    def _load_state(self) -> dict[str, int]:
        if self.state_path.exists():
            try:
                return json.loads(self.state_path.read_text(encoding="utf-8"))
            except Exception as exc:
                logger.warning("Could not read state file, starting fresh: %s", exc)
        return {}

    def _save_state(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def _enqueue_failed_batch(self, events: list[dict]) -> None:
        with self.queue_path.open("a", encoding="utf-8") as f:
            for ev in events:
                f.write(json.dumps(ev) + "\n")

    def _flush_queue(self) -> None:
        if not self.queue_path.exists():
            return
        lines = [ln.strip() for ln in self.queue_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            self.queue_path.unlink(missing_ok=True)
            return
        queued_events = []
        for ln in lines:
            try:
                queued_events.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
        if queued_events and self._post_events(queued_events, enqueue_on_fail=False):
            self.queue_path.unlink(missing_ok=True)
            logger.info("Flushed %d buffered events after reconnect.", len(queued_events))

    def _post_events(self, events: list[dict], enqueue_on_fail: bool = True) -> bool:
        if not events:
            return True
        url = f"{self.server_url}/api/v1/ingest"
        payload = {"hostname": self.hostname, "os_type": "windows", "events": events}
        for attempt in range(3):
            try:
                resp = self.session.post(url, json=payload, timeout=10, verify=self.verify_tls)
                if resp.status_code in (200, 201):
                    data = resp.json()
                    logger.info(
                        "Forwarded %d event(s) (ingested=%s, dup=%s, alerts=%s)",
                        len(events),
                        data.get("ingested"),
                        data.get("duplicates"),
                        data.get("alerts_triggered"),
                    )
                    return True
                logger.warning("Server returned HTTP %s: %s", resp.status_code, resp.text[:200])
                if resp.status_code in (401, 403):
                    return False
            except requests.RequestException as exc:
                logger.warning("Transmission attempt %d failed: %s", attempt + 1, exc)
            time.sleep(2 ** attempt)

        if enqueue_on_fail:
            self._enqueue_failed_batch(events)
            logger.warning("Buffered %d event(s) locally due to network outage.", len(events))
        return False

    def send_heartbeat(self) -> None:
        url = f"{self.server_url}/api/v1/heartbeat"
        payload = {
            "hostname": self.hostname,
            "os_type": "windows",
            "configured_sources": self.channels,
            "version": "1.0.0",
        }
        try:
            resp = self.session.post(url, json=payload, timeout=8, verify=self.verify_tls)
            if resp.status_code == 200:
                logger.debug("Heartbeat acknowledged by %s", self.server_url)
            else:
                logger.warning("Heartbeat HTTP %s: %s", resp.status_code, resp.text[:150])
        except requests.RequestException as exc:
            logger.warning("Heartbeat failed: %s", exc)

    def _heartbeat_loop(self) -> None:
        while not self.stop_event.is_set():
            self.send_heartbeat()
            self.stop_event.wait(self.heartbeat_interval)

    def _read_channel_powershell(self, channel: str, last_record_id: int) -> tuple[list[dict], int]:
        """Query explicitly configured Windows Event Log channel for records > last_record_id."""
        # Handle log clearing/rotation: if latest RecordId < last_record_id, reset bookmark to 0
        ps_script = f"""
$ErrorActionPreference = 'SilentlyContinue'
$channel = '{channel.replace("'", "''")}'
$lastId = {int(last_record_id)}
$latest = Get-WinEvent -LogName $channel -MaxEvents 1
if (-not $latest) {{ '[]'; exit 0 }}
if ($latest.RecordId -lt $lastId) {{ $lastId = 0 }}
if ($lastId -eq 0) {{
    $events = Get-WinEvent -LogName $channel -MaxEvents {self.batch_size} | Sort-Object RecordId
}} else {{
    $xpath = "*[System[(EventRecordID > $lastId)]]"
    $events = Get-WinEvent -LogName $channel -FilterXPath $xpath -MaxEvents {self.batch_size} | Sort-Object RecordId
}}
if (-not $events) {{ '[]'; exit 0 }}
$out = foreach ($e in $events) {{
    $xml = [xml]$e.ToXml()
    $dataMap = @{{}}
    foreach ($d in $xml.Event.EventData.Data) {{
        if ($d.Name) {{ $dataMap[$d.Name] = [string]$d.'#text' }}
    }}
    [PSCustomObject]@{{
        RecordId = $e.RecordId
        EventID = $e.Id
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString("o")
        Computer = $e.MachineName
        ProviderName = $e.ProviderName
        LevelDisplayName = $e.LevelDisplayName
        Message = ($e.Message -replace "\\r?\\n", " ")
        TargetUserName = $dataMap["TargetUserName"]
        SubjectUserName = $dataMap["SubjectUserName"]
        IpAddress = $dataMap["IpAddress"]
        SourceIp = $dataMap["SourceIp"]
        DestinationIp = $dataMap["DestinationIp"]
        DestinationPort = $dataMap["DestinationPort"]
        LogonType = $dataMap["LogonType"]
        Image = $dataMap["Image"]
        NewProcessName = $dataMap["NewProcessName"]
        CommandLine = $dataMap["CommandLine"]
        ServiceName = $dataMap["ServiceName"]
    }}
}}
$out | ConvertTo-Json -Depth 4 -Compress
"""
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=20,
        )
        stdout = (proc.stdout or "").strip()
        if not stdout or stdout == "[]":
            return [], last_record_id

        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            return [], last_record_id

        if isinstance(parsed, dict):
            parsed = [parsed]
        if not isinstance(parsed, list):
            return [], last_record_id

        max_id = last_record_id
        normalized_batch = []
        for item in parsed:
            rid = int(item.get("RecordId", 0) or 0)
            if rid > max_id:
                max_id = rid
            user = item.get("TargetUserName") or item.get("SubjectUserName") or ""
            normalized_batch.append({
                "RecordId": rid,
                "event_timestamp": item.get("TimeCreated"),
                "hostname": item.get("Computer") or self.hostname,
                "os_type": "windows",
                "username": user,
                "source_ip": item.get("IpAddress") or item.get("SourceIp") or "",
                "destination_ip": item.get("DestinationIp") or "",
                "source_event_id": str(item.get("EventID") or ""),
                "process_name": item.get("Image") or item.get("NewProcessName") or item.get("ProviderName") or "",
                "command_line": item.get("CommandLine") or "",
                "collector_source": f"windows:{channel}",
                "LogonType": item.get("LogonType") or "",
                "DestinationPort": item.get("DestinationPort") or "",
                "Message": item.get("Message") or "",
                "raw_event": json.dumps(item, ensure_ascii=False),
            })
        return normalized_batch, max_id

    def run_once(self) -> int:
        self._flush_queue()
        total_sent = 0
        for channel in self.channels:
            last_id = int(self.state.get(channel, 0))
            events, new_max_id = self._read_channel_powershell(channel, last_id)
            if events:
                if self._post_events(events):
                    total_sent += len(events)
                self.state[channel] = new_max_id
                self._save_state()
        return total_sent

    def run_forever(self) -> None:
        logger.info("Starting Windows Collector for host '%s' -> %s", self.hostname, self.server_url)
        logger.info("Configured channels: %s", ", ".join(self.channels))
        hb_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
        hb_thread.start()
        try:
            while not self.stop_event.is_set():
                try:
                    self.run_once()
                except Exception as exc:
                    logger.error("Collection cycle error: %s", exc)
                self.stop_event.wait(self.poll_interval)
        except KeyboardInterrupt:
            logger.info("Stopping Windows Collector...")
            self.stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(description="AttackTrace Windows Event Log & Sysmon Collector")
    parser.add_argument("--config", help="Path to JSON collector config file")
    parser.add_argument("--server", help="AttackTrace backend base URL (e.g. https://attacktrace.example.com)")
    parser.add_argument("--token", help="Per-agent authentication token")
    parser.add_argument("--channels", nargs="+", default=None, help="Windows Event Log channels to monitor")
    parser.add_argument("--once", action="store_true", help="Run one collection cycle and exit")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS verification (local dev only)")
    args = parser.parse_args()

    cfg: dict[str, Any] = {}
    if args.config:
        cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    if args.server:
        cfg["server_url"] = args.server
    if args.token:
        cfg["agent_token"] = args.token
    if args.channels:
        cfg["channels"] = args.channels
    if args.insecure:
        cfg["verify_tls"] = False

    if not cfg.get("server_url") or not cfg.get("agent_token"):
        print("Error: server_url and agent_token are required (via --config or --server/--token).", file=sys.stderr)
        sys.exit(1)

    collector = WindowsCollector(cfg)
    if args.once:
        collector.send_heartbeat()
        collector.run_once()
    else:
        collector.run_forever()


if __name__ == "__main__":
    main()
