"""Optional external Threat Intelligence enrichment (AbuseIPDB & VirusTotal) with caching & rate-limit handling."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import timedelta

import requests
from flask import current_app

from attacktrace.extensions import db
from attacktrace.models import ThreatIntelLookup, utcnow

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def validate_indicator(indicator: str) -> tuple[str, str]:
    """Validate and classify indicator as 'ip' or 'domain'. Raises ValueError if invalid."""
    val = (indicator or "").strip()
    if not val:
        raise ValueError("Indicator cannot be empty.")
    try:
        ip_obj = ipaddress.ip_address(val)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            return val, "private_ip"
        return val, "ip"
    except ValueError:
        if DOMAIN_RE.match(val):
            return val.lower(), "domain"
    raise ValueError("Invalid public IP address or domain name.")


def lookup_indicator(indicator: str, requested_by: str = "analyst", force_refresh: bool = False) -> list[dict]:
    """Enrich an IP or domain using configured external Threat Intel providers (AbuseIPDB / VirusTotal).

    Never sends raw log payloads—only the single indicator string when explicitly requested.
    """
    val, ind_type = validate_indicator(indicator)
    if ind_type == "private_ip":
        rec = ThreatIntelLookup(
            indicator=val,
            indicator_type="ip",
            provider="Local RFC1918/Loopback Check",
            verdict="Internal / Private IP",
            confidence_score=0,
            details_json=json.dumps({"note": "Private/loopback IP addresses are not sent to external threat intel APIs."}),
            requested_by=requested_by,
        )
        db.session.add(rec)
        db.session.commit()
        return [rec.to_dict()]

    # Return cached lookup within 6 hours unless force_refresh
    if not force_refresh:
        cutoff = utcnow() - timedelta(hours=6)
        cached = (
            ThreatIntelLookup.query.filter(
                ThreatIntelLookup.indicator == val,
                ThreatIntelLookup.looked_up_at >= cutoff,
            )
            .order_by(ThreatIntelLookup.looked_up_at.desc())
            .all()
        )
        if cached:
            return [c.to_dict() for c in cached]

    results: list[dict] = []
    abuse_key = current_app.config.get("ABUSEIPDB_API_KEY", "")
    vt_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")

    if ind_type == "ip" and abuse_key:
        results.append(_query_abuseipdb(val, abuse_key, requested_by))

    if vt_key:
        results.append(_query_virustotal(val, ind_type, vt_key, requested_by))

    if not results:
        rec = ThreatIntelLookup(
            indicator=val,
            indicator_type=ind_type,
            provider="Not Configured",
            verdict="API Key Not Set",
            confidence_score=None,
            details_json=json.dumps({
                "note": "Set ABUSEIPDB_API_KEY or VIRUSTOTAL_API_KEY in environment variables to enable live enrichment."
            }),
            error_message="No external threat intelligence API key configured.",
            requested_by=requested_by,
        )
        db.session.add(rec)
        db.session.commit()
        results.append(rec.to_dict())

    return results


def _query_abuseipdb(ip_addr: str, api_key: str, requested_by: str) -> dict:
    verdict = "Unknown"
    score = None
    details = {}
    err_msg = None
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip_addr, "maxAgeInDays": 90},
            timeout=8,
        )
        if resp.status_code == 429:
            verdict = "Rate Limited"
            err_msg = "AbuseIPDB API rate limit reached (HTTP 429)."
        elif resp.status_code != 200:
            verdict = "Lookup Failed"
            err_msg = f"AbuseIPDB returned HTTP {resp.status_code}."
        else:
            data = resp.json().get("data", {})
            score = int(data.get("abuseConfidenceScore", 0))
            if score >= 75:
                verdict = "Malicious / High Abuse"
            elif score >= 25:
                verdict = "Suspicious"
            else:
                verdict = "Clean / Low Risk"
            details = {
                "countryCode": data.get("countryCode"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "totalReports": data.get("totalReports"),
                "usageType": data.get("usageType"),
            }
    except requests.RequestException as exc:
        verdict = "Connection Error"
        err_msg = str(exc)

    rec = ThreatIntelLookup(
        indicator=ip_addr,
        indicator_type="ip",
        provider="AbuseIPDB",
        verdict=verdict,
        confidence_score=score,
        details_json=json.dumps(details),
        error_message=err_msg,
        requested_by=requested_by,
    )
    db.session.add(rec)
    db.session.commit()
    return rec.to_dict()


def _query_virustotal(indicator: str, ind_type: str, api_key: str, requested_by: str) -> dict:
    verdict = "Unknown"
    score = None
    details = {}
    err_msg = None
    endpoint = (
        f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}"
        if ind_type == "ip"
        else f"https://www.virustotal.com/api/v3/domains/{indicator}"
    )
    try:
        resp = requests.get(endpoint, headers={"x-apikey": api_key}, timeout=8)
        if resp.status_code == 429:
            verdict = "Rate Limited"
            err_msg = "VirusTotal API rate limit reached (HTTP 429)."
        elif resp.status_code != 200:
            verdict = "Lookup Failed"
            err_msg = f"VirusTotal returned HTTP {resp.status_code}."
        else:
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))
            total = max(mal + susp + harmless + int(stats.get("undetected", 0)), 1)
            score = min(100, int(((mal * 2 + susp) / total) * 100))
            if mal >= 3:
                verdict = "Malicious"
            elif mal >= 1 or susp >= 2:
                verdict = "Suspicious"
            else:
                verdict = "Clean"
            details = {
                "malicious_engines": mal,
                "suspicious_engines": susp,
                "harmless_engines": harmless,
                "reputation": attrs.get("reputation"),
                "as_owner": attrs.get("as_owner"),
            }
    except requests.RequestException as exc:
        verdict = "Connection Error"
        err_msg = str(exc)

    rec = ThreatIntelLookup(
        indicator=indicator,
        indicator_type=ind_type,
        provider="VirusTotal",
        verdict=verdict,
        confidence_score=score,
        details_json=json.dumps(details),
        error_message=err_msg,
        requested_by=requested_by,
    )
    db.session.add(rec)
    db.session.commit()
    return rec.to_dict()
