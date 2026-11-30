from __future__ import annotations

import json
from typing import Any

import pandas as pd


FIELD_ALIASES = {
    "timestamp": [
        "timestamp", "created_at", "generated_at",
        "first_seen", "time", "last_seen",
    ],
    "severity": [
        "severity", "risk_level", "risklevel",
        "level", "priority",
    ],
    "source_ip": [
        "source_ip", "ip", "source_ips",
        "ip_address", "client_ip",
    ],
    "username": [
        "username", "user", "actor",
        "target_username",
    ],
    "event_type": [
        "event_type", "alert_type", "type",
        "attack", "rule_name", "rule",
        "classification", "category",
    ],
    "description": [
        "description", "details", "evidence",
        "findings", "attack",
    ],
    "risk_score": [
        "risk_score", "riskscore", "threat_confidence",
    ],
    "status": [
        "status", "classification",
    ],
}


SEVERITY_ALIASES = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
    "INFORMATIONAL": "INFO",
    "INFORMATION": "INFO",
}


def _lookup(data: dict, aliases: list[str]) -> Any:
    """Find a field without depending on capitalization."""
    lowered = {
        str(key).lower().replace(" ", "_"): value
        for key, value in data.items()
    }

    for alias in aliases:
        key = alias.lower().replace(" ", "_")

        if key in lowered and lowered[key] is not None:
            return lowered[key]

    return None


def _safe_text(value: Any) -> str:
    if value is None:
        return ""

    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, default=str)

    return str(value)


def _nested_ip(data: dict) -> Any:
    """Extract IP addresses from nested SIEM entities."""
    entities = data.get("entities")

    if isinstance(entities, dict):
        value = entities.get("source_ip")

        if isinstance(value, list):
            return ", ".join(map(str, value))

        return value

    return None


def normalize_record(record: dict) -> dict:
    """Convert a source record into a common dashboard schema."""
    data = record.get("data", {})

    if not isinstance(data, dict):
        data = {}

    severity = _lookup(data, FIELD_ALIASES["severity"])
    severity_text = str(severity or "UNKNOWN").upper()

    severity_text = SEVERITY_ALIASES.get(
        severity_text, "UNKNOWN"
    )

    source_ip = _lookup(data, FIELD_ALIASES["source_ip"])

    if source_ip is None:
        source_ip = _nested_ip(data)

    timestamp = _lookup(data, FIELD_ALIASES["timestamp"])

    risk_score = _lookup(data, FIELD_ALIASES["risk_score"])

    try:
        risk_score = float(risk_score) if risk_score is not None else None
    except (TypeError, ValueError):
        risk_score = None

    description = _lookup(data, FIELD_ALIASES["description"])

    return {
        "module_id": record.get("module_id", "UNKNOWN"),
        "module": record.get("module", "Unknown Module"),
        "record_type": record.get("record_type", "record"),
        "report_file": record.get("report_file", ""),
        "timestamp": timestamp,
        "severity": severity_text,
        "source_ip": _safe_text(source_ip),
        "username": _safe_text(
            _lookup(data, FIELD_ALIASES["username"])
        ),
        "event_type": _safe_text(
            _lookup(data, FIELD_ALIASES["event_type"])
        ),
        "description": _safe_text(description),
        "risk_score": risk_score,
        "status": _safe_text(
            _lookup(data, FIELD_ALIASES["status"])
        ),
        "raw_data": data,
    }


def normalize_records(records: list[dict]) -> pd.DataFrame:
    """Normalize multiple records into a DataFrame."""
    normalized = [
        normalize_record(record)
        for record in records
    ]

    columns = [
        "module_id", "module", "record_type",
        "report_file", "timestamp", "severity",
        "source_ip", "username", "event_type",
        "description", "risk_score", "status",
        "raw_data",
    ]

    frame = pd.DataFrame(normalized, columns=columns)

    if not frame.empty:
        frame["timestamp"] = pd.to_datetime(
            frame["timestamp"],
            errors="coerce",
            utc=True,
        )

        frame["severity"] = frame["severity"].fillna("UNKNOWN")

    return frame
