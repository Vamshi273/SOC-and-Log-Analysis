import csv
import html
import json
from pathlib import Path

from .models import CorrelatedIncident


class IncidentReporter:
    def __init__(self, output_directory="reports"):
        self.output_directory = Path(output_directory)
        self.output_directory.mkdir(parents=True, exist_ok=True)

    def to_dict(self, incidents):
        return {
            "summary": {
                "total_incidents": len(incidents),
                "critical": sum(i.severity.value == "CRITICAL" for i in incidents),
                "high": sum(i.severity.value == "HIGH" for i in incidents),
                "medium": sum(i.severity.value == "MEDIUM" for i in incidents),
                "low": sum(i.severity.value == "LOW" for i in incidents),
            },
            "incidents": [incident.to_dict() for incident in incidents],
        }

    def write_json(self, incidents):
        path = self.output_directory / "incidents.json"
        path.write_text(
            json.dumps(self.to_dict(incidents), indent=4, default=str),
            encoding="utf-8",
        )
        return path

    def write_csv(self, incidents):
        path = self.output_directory / "incidents.csv"
        fields = [
            "incident_id", "title", "rule_name", "severity",
            "risk_score", "event_count", "description",
        ]

        with path.open("w", newline="", encoding="utf-8-sig") as file:
            writer = csv.DictWriter(file, fieldnames=fields)
            writer.writeheader()

            for incident in incidents:
                writer.writerow({
                    "incident_id": incident.incident_id,
                    "title": incident.title,
                    "rule_name": incident.rule_name,
                    "severity": incident.severity.value,
                    "risk_score": incident.risk_score,
                    "event_count": len(incident.events),
                    "description": incident.description,
                })

        return path

    def write_html(self, incidents):
        path = self.output_directory / "incidents.html"
        rows = []

        for incident in incidents:
            rows.append(
                "<tr>"
                f"<td>{html.escape(incident.title)}</td>"
                f"<td>{html.escape(incident.rule_name)}</td>"
                f"<td>{html.escape(incident.severity.value)}</td>"
                f"<td>{incident.risk_score}</td>"
                f"<td>{len(incident.events)}</td>"
                f"<td>{html.escape(incident.description)}</td>"
                "</tr>"
            )

        document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SIEM Correlation Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 30px; background: #f4f5f8; }}
h1 {{ color: #20243a; }}
table {{ width: 100%; border-collapse: collapse; background: white; }}
th, td {{ padding: 12px; border: 1px solid #ddd; text-align: left; }}
th {{ background: #252b45; color: white; }}
tr:nth-child(even) {{ background: #f2f2f2; }}
</style>
</head>
<body>
<h1>SIEM Security Incident Report</h1>
<p>Total correlated incidents: {len(incidents)}</p>
<table>
<thead>
<tr><th>Title</th><th>Rule</th><th>Severity</th>
<th>Risk Score</th><th>Events</th><th>Description</th></tr>
</thead>
<tbody>
{"".join(rows)}
</tbody>
</table>
</body>
</html>"""

        path.write_text(document, encoding="utf-8")
        return path

    def generate(self, incidents, formats=("json", "csv", "html")):
        writers = {
            "json": self.write_json,
            "csv": self.write_csv,
            "html": self.write_html,
        }

        generated = {}

        for report_format in formats:
            if report_format not in writers:
                raise ValueError(f"Unsupported report format: {report_format}")

            generated[report_format] = writers[report_format](incidents)

        return generated
