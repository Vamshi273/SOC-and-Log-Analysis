import json

import pandas as pd

from security_dashboard.normalizer import normalize_records
from security_dashboard.metrics import (
    calculate_metrics,
    filter_records,
)
from security_dashboard.exporters import export_csv, export_json
from security_dashboard.data_loader import load_all_reports


def sample_records():
    return [
        {
            "module_id": "01",
            "module": "Windows Event Log Analysis",
            "record_type": "alerts",
            "report_file": "security_report.json",
            "data": {
                "severity": "CRITICAL",
                "source_ip": "192.168.1.10",
                "username": "admin",
                "event_type": "Brute Force",
                "description": "Repeated login failures",
                "risk_score": 95,
                "timestamp": "2026-11-30T10:00:00Z",
            },
        },
        {
            "module_id": "02",
            "module": "Linux Authentication Analysis",
            "record_type": "alerts",
            "report_file": "linux_auth_report.json",
            "data": {
                "severity": "HIGH",
                "source_ip": "10.0.0.5",
                "username": "root",
                "event_type": "Failed Login",
                "description": "Suspicious authentication",
                "timestamp": "2026-11-30T11:00:00Z",
            },
        },
    ]


def test_normalize_records():
    frame = normalize_records(sample_records())

    assert len(frame) == 2
    assert frame.iloc[0]["severity"] == "CRITICAL"
    assert frame.iloc[1]["severity"] == "HIGH"


def test_calculate_metrics():
    frame = normalize_records(sample_records())
    metrics = calculate_metrics(frame)

    assert metrics["total_records"] == 2
    assert metrics["total_modules"] == 2
    assert metrics["critical_alerts"] == 1
    assert metrics["high_alerts"] == 1


def test_filter_by_severity():
    frame = normalize_records(sample_records())

    filtered = filter_records(frame, severity="CRITICAL")

    assert len(filtered) == 1
    assert filtered.iloc[0]["severity"] == "CRITICAL"


def test_filter_by_module():
    frame = normalize_records(sample_records())

    filtered = filter_records(
        frame,
        module="Linux Authentication Analysis",
    )

    assert len(filtered) == 1
    assert filtered.iloc[0]["module_id"] == "02"


def test_search_records():
    frame = normalize_records(sample_records())

    filtered = filter_records(frame, search="root")

    assert len(filtered) == 1
    assert filtered.iloc[0]["username"] == "root"


def test_csv_export():
    frame = normalize_records(sample_records())

    exported = export_csv(frame)

    assert isinstance(exported, bytes)
    assert b"CRITICAL" in exported
    assert b"raw_data" not in exported


def test_json_export():
    frame = normalize_records(sample_records())

    exported = export_json(frame)
    records = json.loads(exported.decode("utf-8"))

    assert len(records) == 2
    assert records[0]["severity"] == "CRITICAL"
    assert "raw_data" not in records[0]


def test_load_all_reports(tmp_path):
    report_dir = (
        tmp_path
        / "01_Windows_Event_Log_Analysis"
        / "reports"
    )
    report_dir.mkdir(parents=True)

    report = {
        "summary": {"total": 1},
        "alerts": [
            {
                "severity": "HIGH",
                "source_ip": "192.168.1.20",
                "description": "Test alert",
            }
        ],
    }

    report_path = report_dir / "security_report.json"
    report_path.write_text(
        json.dumps(report),
        encoding="utf-8",
    )

    result = load_all_reports(tmp_path)

    assert result["discovered_files"] == 1
    assert len(result["loaded_files"]) == 1
    assert len(result["records"]) == 1
    assert len(result["errors"]) == 0
