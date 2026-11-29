import csv
import json

from ioc_extractor.reporter import generate_reports


def sample_analysis():
    return {
        "summary": {
            "total_indicators": 2,
            "suspicious_indicators": 1,
            "severity_counts": {
                "INFO": 1,
                "LOW": 0,
                "MEDIUM": 0,
                "HIGH": 1,
                "CRITICAL": 0,
            },
        },
        "findings": [
            {
                "type": "ipv4",
                "value": "8.8.8.8",
                "risk_score": 0,
                "severity": "INFO",
                "suspicious": False,
                "reasons": ["Publicly routable IP address"],
                "metadata": {"ip_classification": "PUBLIC"},
            },
            {
                "type": "domains",
                "value": "malware-example.com",
                "risk_score": 60,
                "severity": "HIGH",
                "suspicious": True,
                "reasons": ["Suspicious domain keywords: malware"],
                "metadata": {},
            },
        ],
    }


def test_generate_json_and_csv_reports(tmp_path):
    result = generate_reports(sample_analysis(), tmp_path)

    json_path = tmp_path / "ioc_analysis.json"
    csv_path = tmp_path / "ioc_analysis.csv"

    assert json_path.exists()
    assert csv_path.exists()
    assert result["total_reports"] == 2


def test_json_report_content(tmp_path):
    generate_reports(sample_analysis(), tmp_path)

    path = tmp_path / "ioc_analysis.json"

    with path.open("r", encoding="utf-8") as file:
        report = json.load(file)

    assert report["tool"] == "IOC Extractor"
    assert report["summary"]["total_indicators"] == 2
    assert len(report["findings"]) == 2


def test_csv_report_content(tmp_path):
    generate_reports(sample_analysis(), tmp_path)

    path = tmp_path / "ioc_analysis.csv"

    with path.open("r", encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 2
    assert rows[0]["value"] == "8.8.8.8"
    assert rows[1]["severity"] == "HIGH"


def test_report_directory_creation(tmp_path):
    output = tmp_path / "nested" / "reports"

    result = generate_reports(sample_analysis(), output)

    assert output.exists()
    assert (output / "ioc_analysis.json").exists()
    assert (output / "ioc_analysis.csv").exists()
    assert result["total_reports"] == 2


def test_empty_report_generation(tmp_path):
    analysis = {
        "summary": {
            "total_indicators": 0,
            "suspicious_indicators": 0,
            "severity_counts": {
                "INFO": 0,
                "LOW": 0,
                "MEDIUM": 0,
                "HIGH": 0,
                "CRITICAL": 0,
            },
        },
        "findings": [],
    }

    generate_reports(analysis, tmp_path)

    with (tmp_path / "ioc_analysis.json").open(
        "r", encoding="utf-8"
    ) as file:
        report = json.load(file)

    assert report["findings"] == []
