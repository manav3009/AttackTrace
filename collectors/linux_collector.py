#!/usr/bin/env python3
"""AttackTrace Linux Endpoint Collector.

Operates independently of the browser to tail explicitly configured Linux log files
(/var/log/auth.log, /var/log/secure, /var/log/syslog) or systemd journald,
tracks inode + byte offset to survive log rotation without duplicate records,
buffers locally on network outages, and forwards events over authenticated HTTPS.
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
    format="%(asctime)s [AttackTrace-LinuxCollector] %(levelname)s: %(message)s",
)
logger = logging.getLogger("attacktrace.linux_collector")


class LinuxCollector:
    def __init__(self, config: dict[str, Any]):
        self.server_url = config["server_url"].rstrip("/")
        self.agent_token = config["agent_token"]
        self.hostname = config.get("hostname") or socket.gethostname()
        self.log_files = config.get("log_files") or ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog"]
        self.use_journald = bool(config.get("use_journald", False))
        self.journald_units = config.get("journald_units") or ["sshd", "sudo", "systemd"]
        self.poll_interval = int(config.get("poll_interval_seconds", 3))
        self.heartbeat_interval = int(config.get("heartbeat_interval_seconds", 30))
        self.verify_tls = bool(config.get("verify_tls", True))
        self.state_path = Path(config.get("state_file", "attacktrace_linux_state.json"))
        self.queue_path = Path(config.get("queue_file", "attacktrace_linux_queue.jsonl"))
        self.state = self._load_state()
        self.stop_event = threading.Event()
        self.session = requests.Session()
        self.session.headers.update({
            "X-Agent-Token": self.agent_token,
            "Content-Type": "application/json",
            "User-Agent": "AttackTrace-LinuxCollector/1.0",
        })

    def _load_state(self) -> dict[str, Any]:
        if self.state_path.exists():
            try:
                return json.loads(self.state_path.read_text(encoding="utf-8"))
            except Exception as exc:
                logger.warning("Could not read state file, starting fresh: %s", exc)
        return {"files": {}, "journald_cursor": None}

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
        payload = {"hostname": self.hostname, "os_type": "linux", "events": events}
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
        sources = [p for p in self.log_files if os.path.exists(p)]
        if self.use_journald:
            sources.append("journald")
        url = f"{self.server_url}/api/v1/heartbeat"
        payload = {
            "hostname": self.hostname,
            "os_type": "linux",
            "configured_sources": sources or self.log_files,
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

    def _read_log_file(self, path_str: str) -> list[dict]:
        path = Path(path_str)
        if not path.exists() or not path.is_file():
            return []

        stat = path.stat()
        inode = getattr(stat, "st_ino", 0)
        size = stat.st_size
        file_state = self.state.setdefault("files", {}).get(path_str, {})
        prev_inode = file_state.get("inode")
        prev_offset = int(file_state.get("offset", 0))

        # Detect log rotation or file truncation
        if prev_inode is not None and (prev_inode != inode or size < prev_offset):
            logger.info("Detected log rotation/truncation on %s; resetting offset to 0.", path_str)
            prev_offset = 0

        if prev_inode is None and size > 65536:
            # First run on a large existing file: tail recent 32KB to avoid flooding historical backlog
            prev_offset = max(0, size - 32768)

        events = []
        with path.open("r", encoding="utf-8", errors="replace") as f:
            f.seek(prev_offset)
            for line in f:
                ln = line.strip()
                if not ln:
                    continue
                events.append({
                    "raw_line": ln,
                    "hostname": self.hostname,
                    "collector_source": f"linux:{path_str}",
                })
            new_offset = f.tell()

        self.state["files"][path_str] = {"inode": inode, "offset": new_offset}
        return events

    def _read_journald(self) -> list[dict]:
        if not self.use_journald:
            return []
        cmd = ["journalctl", "-o", "json", "-n", "100", "--no-pager"]
        cursor = self.state.get("journald_cursor")
        if cursor:
            cmd = ["journalctl", "-o", "json", f"--after-cursor={cursor}", "-n", "100", "--no-pager"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        except Exception as exc:
            logger.debug("journalctl unavailable: %s", exc)
            return []

        events = []
        new_cursor = cursor
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            new_cursor = entry.get("__CURSOR") or new_cursor
            msg = entry.get("MESSAGE", "")
            comm = entry.get("_COMM", "journald")
            host = entry.get("_HOSTNAME") or self.hostname
            ts_us = entry.get("__REALTIME_TIMESTAMP")
            ts_val = int(ts_us) / 1_000_000.0 if ts_us else time.time()
            events.append({
                "event_timestamp": ts_val,
                "hostname": host,
                "os_type": "linux",
                "process_name": comm,
                "raw_line": f"{host} {comm}: {msg}",
                "collector_source": "linux:journald",
            })
        if new_cursor:
            self.state["journald_cursor"] = new_cursor
        return events

    def run_once(self) -> int:
        self._flush_queue()
        batch: list[dict] = []
        for lf in self.log_files:
            batch.extend(self._read_log_file(lf))
        batch.extend(self._read_journald())

        sent = 0
        if batch:
            # Send in chunks of 100
            for i in range(0, len(batch), 100):
                chunk = batch[i : i + 100]
                if self._post_events(chunk):
                    sent += len(chunk)
        self._save_state()
        return sent

    def run_forever(self) -> None:
        logger.info("Starting Linux Collector for host '%s' -> %s", self.hostname, self.server_url)
        logger.info("Configured log files: %s", ", ".join(self.log_files))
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
            logger.info("Stopping Linux Collector...")
            self.stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(description="AttackTrace Linux Auth & System Log Collector")
    parser.add_argument("--config", help="Path to JSON collector config file")
    parser.add_argument("--server", help="AttackTrace backend base URL (e.g. https://attacktrace.example.com)")
    parser.add_argument("--token", help="Per-agent authentication token")
    parser.add_argument("--files", nargs="+", default=None, help="Explicit log files to tail")
    parser.add_argument("--journald", action="store_true", help="Also collect from systemd journald")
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
    if args.files:
        cfg["log_files"] = args.files
    if args.journald:
        cfg["use_journald"] = True
    if args.insecure:
        cfg["verify_tls"] = False

    if not cfg.get("server_url") or not cfg.get("agent_token"):
        print("Error: server_url and agent_token are required (via --config or --server/--token).", file=sys.stderr)
        sys.exit(1)

    collector = LinuxCollector(cfg)
    if args.once:
        collector.send_heartbeat()
        collector.run_once()
    else:
        collector.run_forever()


if __name__ == "__main__":
    main()
