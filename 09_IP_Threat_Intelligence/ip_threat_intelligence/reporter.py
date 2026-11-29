import csv
import json
from pathlib import Path


def generate_reports(analysis, output_dir="reports"):
    """Generate CSV and JSON threat intelligence reports."""

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    results = analysis["results"]

    fields = [
        "ip",
        "ip_version",
        "is_global",
        "total_observations",
        "total_event_count",
        "sources",
        "event_types",
        "first_seen",
        "last_seen",
        "is_listed",
        "threat_confidence",
        "threat_categories",
        "risk_score",
        "severity",
    ]

    def prepare_row(record):
        row = {}

        for field in fields:
            value = record.get(field, "")

            if isinstance(value, list):
                value = "; ".join(map(str, value))

            row[field] = value

        return row

    analysis_csv = output_path / "ip_analysis.csv"

    with analysis_csv.open(
        "w", encoding="utf-8-sig", newline=""
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for record in results:
            writer.writerow(prepare_row(record))

    alerts = [
        record for record in results
        if record["severity"] in ("HIGH", "CRITICAL")
    ]

    alerts_csv = output_path / "ip_threat_alerts.csv"

    with alerts_csv.open(
        "w", encoding="utf-8-sig", newline=""
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for record in alerts:
            writer.writerow(prepare_row(record))

    json_report = output_path / "ip_analysis.json"

    with json_report.open("w", encoding="utf-8") as file:
        json.dump(analysis, file, indent=4, ensure_ascii=False)

    return {
        "analysis_csv": str(analysis_csv),
        "alerts_csv": str(alerts_csv),
        "json_report": str(json_report),
        "alert_count": len(alerts),
    }
