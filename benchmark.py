"""Reproducible benchmark for AttackTrace log ingestion throughput, rule count, and detection latency."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from attacktrace import create_app
from attacktrace.config import TestConfig
from attacktrace.extensions import db
from attacktrace.models import Alert, DetectionRule, Event, Incident
from attacktrace.pipeline import ingest_records


def run_benchmark(batch_size: int = 500) -> dict:
    app = create_app(TestConfig)
    with app.app_context():
        total_rules = DetectionRule.query.count()
        sigma_rules = DetectionRule.query.filter_by(is_sigma=True).count()
        built_in_rules = total_rules - sigma_rules

        now_iso = datetime.now(timezone.utc).isoformat()
        records = []
        for i in range(batch_size):
            if i % 20 == 0:
                records.append({
                    "event_uid": f"bench-{i}",
                    "event_timestamp": now_iso,
                    "hostname": f"WIN-BENCH-{i % 5}",
                    "os_type": "windows",
                    "username": "bench_user",
                    "source_ip": "198.51.100.44",
                    "source_event_id": "1",
                    "process_name": "powershell.exe",
                    "command_line": "powershell.exe -EncodedCommand SQBFAFgA",
                })
            elif i % 15 == 0:
                records.append({
                    "event_uid": f"bench-{i}",
                    "event_timestamp": now_iso,
                    "hostname": f"LIN-BENCH-{i % 5}",
                    "os_type": "linux",
                    "username": "ops",
                    "source_ip": "203.0.113.77",
                    "event_category": "ssh_auth_failure",
                    "source_event_id": "sshd_failed",
                })
            else:
                records.append({
                    "event_uid": f"bench-{i}",
                    "event_timestamp": now_iso,
                    "hostname": f"SRV-BENCH-{i % 5}",
                    "os_type": "linux",
                    "username": "svc",
                    "source_ip": "10.0.0.15",
                    "event_category": "system_event",
                    "source_event_id": "systemd",
                })

        t0 = time.perf_counter()
        res = ingest_records(records, default_source="benchmark", is_synthetic=True)
        elapsed_s = time.perf_counter() - t0

        throughput = round(res["ingested"] / elapsed_s, 1) if elapsed_s > 0 else 0.0
        avg_latency_ms = round((elapsed_s / max(res["ingested"], 1)) * 1000, 2)

        result = {
            "events_ingested": res["ingested"],
            "alerts_triggered": res["alerts_triggered"],
            "incidents_created": Incident.query.count(),
            "total_rules": total_rules,
            "built_in_rules": built_in_rules,
            "sigma_rules": sigma_rules,
            "elapsed_seconds": round(elapsed_s, 3),
            "throughput_events_per_sec": throughput,
            "avg_processing_latency_ms": avg_latency_ms,
        }
        db.session.remove()
        db.drop_all()
        return result


if __name__ == "__main__":
    metrics = run_benchmark(500)
    print(json.dumps(metrics, indent=2))
