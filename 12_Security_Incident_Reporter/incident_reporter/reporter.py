import csv
import html
import json
from pathlib import Path
from typing import Any

from .models import Incident


class IncidentReporter:
    def __init__(self, output_directory: str | Path = "reports") -> None:
        self.output_directory = Path(output_directory)
        self.output_directory.mkdir(parents=True, exist_ok=True)

    def export_json(self, incidents: list[Incident], filename: str = "incidents.json") -> Path:
        path = self.output_directory / filename
        data = [incident.to_dict() for incident in incidents]

        path.write_text(
            json.dumps(data, indent=4, ensure_ascii=False),
            encoding="utf-8",
        )
        return path

    def export_csv(self, incidents: list[Incident], filename: str = "incidents.csv") -> Path:
        path = self.output_directory / filename

        fields = [
            "incident_id",
            "title",
            "category",
            "severity",
            "status",
            "reported_by",
            "assigned_to",
            "affected_assets",
            "created_at",
            "updated_at",
            "resolved_at",
            "evidence_count",
            "timeline_entries",
            "root_cause",
            "remediation",
        ]

        with path.open("w", newline="", encoding="utf-8-sig") as file:
            writer = csv.DictWriter(file, fieldnames=fields)
            writer.writeheader()

            for incident in incidents:
                writer.writerow({
                    "incident_id": incident.incident_id,
                    "title": incident.title,
                    "category": incident.category.value,
                    "severity": incident.severity.value,
                    "status": incident.status.value,
                    "reported_by": incident.reported_by,
                    "assigned_to": incident.assigned_to or "",
                    "affected_assets": "; ".join(incident.affected_assets),
                    "created_at": incident.created_at.isoformat(),
                    "updated_at": incident.updated_at.isoformat(),
                    "resolved_at": (
                        incident.resolved_at.isoformat()
                        if incident.resolved_at else ""
                    ),
                    "evidence_count": len(incident.evidence),
                    "timeline_entries": len(incident.timeline),
                    "root_cause": incident.root_cause or "",
                    "remediation": incident.remediation or "",
                })

        return path

    @staticmethod
    def _safe(value: Any) -> str:
        return html.escape(str(value if value is not None else ""))

    def export_html(self, incidents: list[Incident], filename: str = "incidents.html") -> Path:
        path = self.output_directory / filename

        total = len(incidents)
        critical = sum(i.severity.value == "CRITICAL" for i in incidents)
        high = sum(i.severity.value == "HIGH" for i in incidents)
        open_count = sum(i.status.value == "OPEN" for i in incidents)

        rows = []

        for incident in incidents:
            severity = self._safe(incident.severity.value)
            status = self._safe(incident.status.value)

            evidence_rows = "".join(
                f"<li><strong>{self._safe(item.name)}</strong> — "
                f"{self._safe(item.description)} "
                f"(Source: {self._safe(item.source)})</li>"
                for item in incident.evidence
            ) or "<li>No evidence recorded.</li>"

            timeline_rows = "".join(
                f"<li><strong>{self._safe(item.timestamp.isoformat())}</strong> "
                f"— {self._safe(item.action)}: "
                f"{self._safe(item.details)} "
                f"(By: {self._safe(item.performed_by)})</li>"
                for item in sorted(incident.timeline, key=lambda x: x.timestamp)
            ) or "<li>No timeline entries.</li>"

            rows.append(f"""
            <article class="incident">
                <div class="incident-heading">
                    <h2>{self._safe(incident.title)}</h2>
                    <span class="badge {severity.lower()}">{severity}</span>
                    <span class="badge status">{status}</span>
                </div>
                <p><strong>ID:</strong> {self._safe(incident.incident_id)}</p>
                <p><strong>Category:</strong> {self._safe(incident.category.value)}</p>
                <p><strong>Description:</strong> {self._safe(incident.description)}</p>
                <p><strong>Reported by:</strong> {self._safe(incident.reported_by)}</p>
                <p><strong>Assigned to:</strong> {self._safe(incident.assigned_to or "Unassigned")}</p>
                <p><strong>Affected assets:</strong> {self._safe(", ".join(incident.affected_assets))}</p>
                <p><strong>Created:</strong> {self._safe(incident.created_at.isoformat())}</p>
                <p><strong>Updated:</strong> {self._safe(incident.updated_at.isoformat())}</p>
                <p><strong>Root cause:</strong> {self._safe(incident.root_cause or "Not recorded")}</p>
                <p><strong>Remediation:</strong> {self._safe(incident.remediation or "Not recorded")}</p>
                <h3>Evidence ({len(incident.evidence)})</h3>
                <ul>{evidence_rows}</ul>
                <h3>Timeline ({len(incident.timeline)})</h3>
                <ul>{timeline_rows}</ul>
            </article>
            """)

        document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Incident Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 0; background: #f1f5f9; color: #172033; }}
header {{ background: #172554; color: white; padding: 28px 5%; }}
main {{ max-width: 1100px; margin: 30px auto; padding: 0 20px; }}
.stats {{ display: flex; flex-wrap: wrap; gap: 15px; margin-bottom: 25px; }}
.stat {{ background: white; padding: 18px; border-radius: 9px; flex: 1; min-width: 130px; }}
.stat strong {{ display: block; font-size: 28px; margin-top: 8px; }}
.incident {{ background: white; padding: 24px; margin-bottom: 22px; border-radius: 10px; border-left: 5px solid #64748b; }}
.incident-heading {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }}
.incident-heading h2 {{ margin-right: auto; }}
.badge {{ padding: 6px 10px; border-radius: 5px; font-size: 12px; font-weight: bold; }}
.critical {{ background: #fee2e2; color: #991b1b; }}
.high {{ background: #ffedd5; color: #9a3412; }}
.medium {{ background: #fef3c7; color: #92400e; }}
.low {{ background: #dcfce7; color: #166534; }}
.status {{ background: #dbeafe; color: #1e40af; }}
h3 {{ margin-top: 25px; }}
li {{ margin: 8px 0; overflow-wrap: anywhere; }}
footer {{ text-align: center; padding: 25px; color: #64748b; }}
</style>
</head>
<body>
<header>
<h1>Security Incident Report</h1>
<p>Incident management and investigation summary</p>
</header>
<main>
<section class="stats">
<div class="stat">Total Incidents<strong>{total}</strong></div>
<div class="stat">Critical<strong>{critical}</strong></div>
<div class="stat">High<strong>{high}</strong></div>
<div class="stat">Open<strong>{open_count}</strong></div>
</section>
{''.join(rows) if rows else '<p>No incidents recorded.</p>'}
</main>
<footer>Generated by Security Incident Reporter</footer>
</body>
</html>
"""

        path.write_text(document, encoding="utf-8")
        return path
