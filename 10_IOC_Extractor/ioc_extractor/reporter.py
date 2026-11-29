import csv
import json
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORT_DIR = PROJECT_ROOT / "reports"


def generate_reports(analysis, output_dir=None):
    """Generate JSON and CSV reports from IOC analysis."""
    report_dir = Path(output_dir) if output_dir else DEFAULT_REPORT_DIR

    if not report_dir.is_absolute():
        report_dir = PROJECT_ROOT / report_dir

    report_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).isoformat()

    report_data = {
        "tool": "IOC Extractor",
        "generated_at": timestamp,
        "summary": analysis["summary"],
        "findings": analysis["findings"],
    }

    json_path = report_dir / "ioc_analysis.json"
    csv_path = report_dir / "ioc_analysis.csv"

    with json_path.open("w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4, ensure_ascii=False)

    fieldnames = [
        "type",
        "value",
        "risk_score",
        "severity",
        "suspicious",
        "reasons",
        "metadata",
    ]

    with csv_path.open(
        "w", newline="", encoding="utf-8-sig"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for finding in analysis["findings"]:
            writer.writerow({
                "type": finding["type"],
                "value": finding["value"],
                "risk_score": finding["risk_score"],
                "severity": finding["severity"],
                "suspicious": finding["suspicious"],
                "reasons": "; ".join(finding["reasons"]),
                "metadata": json.dumps(finding["metadata"]),
            })

    return {
        "json_report": str(json_path),
        "csv_report": str(csv_path),
        "total_reports": 2,
    }
