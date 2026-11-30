import json
import csv

from fim.reporter import generate_reports


def test_generate_json_and_csv_reports(tmp_path):
    analysis = {
        "root_directory": "sample_directory",
        "algorithm": "sha256",
        "summary": {
            "total_checked": 2,
            "unchanged": 1,
            "modified": 1,
            "new": 0,
            "deleted": 0
        },
        "results": [
            {
                "file": "config.txt",
                "status": "MODIFIED",
                "old_hash": "old123",
                "new_hash": "new456"
            },
            {
                "file": "readme.txt",
                "status": "UNCHANGED",
                "old_hash": "same123",
                "new_hash": "same123"
            }
        ]
    }

    reports = generate_reports(analysis, tmp_path)

    json_path = tmp_path / "fim_report.json"
    csv_path = tmp_path / "fim_report.csv"

    assert json_path.exists()
    assert csv_path.exists()
    assert reports["total_reports"] == 2

    with json_path.open(encoding="utf-8") as file:
        data = json.load(file)

    assert data["summary"]["modified"] == 1
    assert len(data["results"]) == 2

    with csv_path.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 2
    assert rows[0]["status"] == "MODIFIED"


def test_report_directory_creation(tmp_path):
    output = tmp_path / "new_reports"

    analysis = {
        "root_directory": "sample",
        "algorithm": "sha256",
        "summary": {
            "total_checked": 0,
            "unchanged": 0,
            "modified": 0,
            "new": 0,
            "deleted": 0
        },
        "results": []
    }

    generate_reports(analysis, output)

    assert output.exists()
    assert (output / "fim_report.json").exists()
    assert (output / "fim_report.csv").exists()


def test_empty_report(tmp_path):
    analysis = {
        "root_directory": "empty",
        "algorithm": "sha256",
        "summary": {
            "total_checked": 0,
            "unchanged": 0,
            "modified": 0,
            "new": 0,
            "deleted": 0
        },
        "results": []
    }

    generate_reports(analysis, tmp_path)

    with (tmp_path / "fim_report.json").open(encoding="utf-8") as file:
        data = json.load(file)

    assert data["results"] == []
