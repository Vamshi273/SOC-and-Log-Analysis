import csv
import json

from incident_reporter.models import (
    Incident,
    IncidentCategory,
    Severity,
)
from incident_reporter.reporter import IncidentReporter


def sample_incident():
    return Incident(
        title="Test Security Incident",
        description="A simulated security incident.",
        category=IncidentCategory.MALWARE,
        severity=Severity.CRITICAL,
        reported_by="SOC Analyst",
        affected_assets=["Test Workstation"],
    )


def test_json_report(tmp_path):
    reporter = IncidentReporter(tmp_path)
    path = reporter.export_json([sample_incident()])

    data = json.loads(path.read_text(encoding="utf-8"))
    assert len(data) == 1
    assert data[0]["severity"] == "CRITICAL"


def test_csv_report(tmp_path):
    reporter = IncidentReporter(tmp_path)
    path = reporter.export_csv([sample_incident()])

    with path.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["title"] == "Test Security Incident"


def test_html_report(tmp_path):
    reporter = IncidentReporter(tmp_path)
    path = reporter.export_html([sample_incident()])

    content = path.read_text(encoding="utf-8")
    assert "Security Incident Report" in content
    assert "Test Security Incident" in content
    assert "CRITICAL" in content


def test_empty_reports(tmp_path):
    reporter = IncidentReporter(tmp_path)

    json_path = reporter.export_json([])
    csv_path = reporter.export_csv([])
    html_path = reporter.export_html([])

    assert json.loads(json_path.read_text(encoding="utf-8")) == []
    assert csv_path.exists()
    assert "No incidents recorded" in html_path.read_text(encoding="utf-8")


def test_html_escapes_untrusted_content(tmp_path):
    reporter = IncidentReporter(tmp_path)
    incident = sample_incident()
    incident.title = "<script>alert('test')</script>"

    path = reporter.export_html([incident])
    content = path.read_text(encoding="utf-8")

    assert "<script>alert" not in content
    assert "&lt;script&gt;" in content
