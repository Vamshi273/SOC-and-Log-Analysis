import csv
import json

from ip_threat_intelligence.analyzer import analyze_dataset
from ip_threat_intelligence.reporter import generate_reports


def test_report_generation(tmp_path):
    analysis = analyze_dataset()

    reports = generate_reports(
        analysis,
        output_dir=tmp_path,
    )

    assert reports["alert_count"] == 3
    assert (tmp_path / "ip_analysis.csv").exists()
    assert (tmp_path / "ip_threat_alerts.csv").exists()
    assert (tmp_path / "ip_analysis.json").exists()


def test_analysis_csv_contains_all_ips(tmp_path):
    analysis = analyze_dataset()

    generate_reports(analysis, output_dir=tmp_path)

    with (tmp_path / "ip_analysis.csv").open(
        encoding="utf-8-sig",
        newline="",
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 4


def test_alert_csv_contains_high_severity_only(tmp_path):
    analysis = analyze_dataset()

    generate_reports(analysis, output_dir=tmp_path)

    with (tmp_path / "ip_threat_alerts.csv").open(
        encoding="utf-8-sig",
        newline="",
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 3
    assert rows[0]["severity"] in ("HIGH", "CRITICAL")


def test_json_report_is_valid(tmp_path):
    analysis = analyze_dataset()

    generate_reports(analysis, output_dir=tmp_path)

    with (tmp_path / "ip_analysis.json").open(
        encoding="utf-8"
    ) as file:
        data = json.load(file)

    assert data["summary"]["unique_ips"] == 4
    assert len(data["results"]) == 4


