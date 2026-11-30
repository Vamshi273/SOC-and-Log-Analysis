from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[2]

MODULE_NAMES = {
    "01": "Windows Event Log Analysis",
    "02": "Linux Authentication Analysis",
    "03": "SSH Brute Force Detection",
    "04": "Apache Access Log Analysis",
    "05": "Failed Login Detection",
    "06": "Privilege Escalation Detection",
    "07": "PowerShell Threat Detection",
    "08": "Suspicious Process Detection",
    "09": "IP Threat Intelligence",
    "10": "IOC Extractor",
    "11": "File Integrity Monitoring",
    "12": "Security Incident Reporter",
    "13": "SIEM Log Correlation",
    "14": "DNS Threat Analysis",
}

RECORD_KEYS = {
    "alerts",
    "incidents",
    "events",
    "results",
    "findings",
}

SKIP_FILES = {
    "authentication_events.csv",
    "ssh_attack_events.csv",
    "failed_login_events.csv",
}


def identify_module(path: Path) -> tuple[str, str]:
    """Identify the originating module from a report path."""
    folder = path.parts[-3] if len(path.parts) >= 3 else ""

    prefix = folder[:2]

    if prefix in MODULE_NAMES:
        return prefix, MODULE_NAMES[prefix]

    return "UNKNOWN", folder or "Unknown Module"


def _records_from_json(data: Any) -> list[tuple[str, dict]]:
    """Extract meaningful records from supported JSON structures."""
    extracted = []

    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                extracted.append(("record", item))
        return extracted

    if not isinstance(data, dict):
        return extracted

    for key, value in data.items():
        if key.lower() not in RECORD_KEYS:
            continue

        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    extracted.append((key, item))

    return extracted


def load_json_report(path: Path) -> tuple[list, str | None]:
    """Load one JSON report safely."""
    try:
        with path.open("r", encoding="utf-8-sig") as file:
            data = json.load(file)

        return _records_from_json(data), None

    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return [], str(exc)


def load_csv_report(path: Path) -> tuple[list, str | None]:
    """Load one CSV report safely."""
    try:
        frame = pd.read_csv(path, encoding="utf-8-sig")
        return [("record", row) for row in frame.to_dict("records")], None

    except (OSError, UnicodeDecodeError, pd.errors.ParserError) as exc:
        return [], str(exc)


def discover_reports(root: Path | None = None) -> list[Path]:
    """Find supported reports belonging to Modules 1–14."""
    root = root or PROJECT_ROOT
    reports = []

    for module_dir in root.glob("[0-9][0-9]_*"):
        if module_dir.name.startswith("15_"):
            continue

        report_dir = module_dir / "reports"

        if not report_dir.is_dir():
            continue

        reports.extend(report_dir.glob("*.json"))
        reports.extend(
            csv for csv in report_dir.glob("*.csv")
            if csv.name not in SKIP_FILES
        )

    return sorted(reports)


def load_all_reports(root: Path | None = None) -> dict:
    """Load available reports and return normalized raw records."""
    root = root or PROJECT_ROOT

    records = []
    errors = []
    loaded_files = []

    reports = discover_reports(root)

    json_modules = {
        path.parts[-3][:2]
        for path in reports
        if path.suffix.lower() == ".json"
    }

    for path in reports:
        module_id, module_name = identify_module(path)

        # Prefer structured JSON when available for a module.
        if path.suffix.lower() == ".csv" and module_id in json_modules:
            continue

        if path.suffix.lower() == ".json":
            extracted, error = load_json_report(path)
        else:
            extracted, error = load_csv_report(path)

        if error:
            errors.append({
                "file": str(path.relative_to(root)),
                "error": error,
            })
            continue

        loaded_files.append(str(path.relative_to(root)))

        for record_type, record in extracted:
            records.append({
                "module_id": module_id,
                "module": module_name,
                "record_type": record_type,
                "report_file": path.name,
                "report_path": str(path.relative_to(root)),
                "data": record,
            })

    return {
        "records": records,
        "errors": errors,
        "loaded_files": loaded_files,
        "discovered_files": len(reports),
    }
