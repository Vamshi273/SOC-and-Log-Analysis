import csv
import json
from datetime import datetime, timezone
from pathlib import Path


def generate_reports(analysis, output_dir="reports"):
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).isoformat()

    report = {
        "generated_at": timestamp,
        "root_directory": analysis["root_directory"],
        "algorithm": analysis["algorithm"],
        "summary": analysis["summary"],
        "results": analysis["results"]
    }

    json_path = output_path / "fim_report.json"
    csv_path = output_path / "fim_report.csv"

    with json_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    fieldnames = [
        "file",
        "status",
        "old_hash",
        "new_hash"
    ]

    with csv_path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(analysis["results"])

    return {
        "json_report": str(json_path.resolve()),
        "csv_report": str(csv_path.resolve()),
        "total_reports": 2
    }
