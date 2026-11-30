import csv
import html
import json
from dataclasses import asdict
from pathlib import Path

from .models import AnalysisResult


def export_json(result: AnalysisResult, output_dir: str) -> str:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)

    output_file = directory / "dns_analysis_report.json"

    data = asdict(result)

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, default=str)

    return str(output_file)


def export_csv(result: AnalysisResult, output_dir: str) -> str:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)

    output_file = directory / "dns_alerts_report.csv"

    fieldnames = [
        "rule_name",
        "severity",
        "risk_score",
        "source_ip",
        "event_count",
        "domains",
        "description",
        "evidence",
    ]

    with output_file.open(
        "w", newline="", encoding="utf-8-sig"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for alert in result.alerts:
            writer.writerow({
                "rule_name": alert.rule_name,
                "severity": alert.severity,
                "risk_score": alert.risk_score,
                "source_ip": alert.source_ip,
                "event_count": alert.event_count,
                "domains": "; ".join(alert.domains),
                "description": alert.description,
                "evidence": "; ".join(alert.evidence),
            })

    return str(output_file)


def export_html(result: AnalysisResult, output_dir: str) -> str:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)

    output_file = directory / "dns_analysis_report.html"

    severity_cards = ""

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        count = result.summary.get(
            "severity_distribution", {}
        ).get(severity, 0)

        severity_cards += f"""
        <div class="card">
            <h3>{severity}</h3>
            <p>{count}</p>
        </div>
        """

    alert_rows = ""

    for alert in result.alerts:
        alert_rows += f"""
        <tr>
            <td>{html.escape(alert.rule_name)}</td>
            <td class="{html.escape(alert.severity.lower())}">
                {html.escape(alert.severity)}
            </td>
            <td>{alert.risk_score}</td>
            <td>{html.escape(alert.source_ip)}</td>
            <td>{alert.event_count}</td>
            <td>{html.escape(", ".join(alert.domains))}</td>
            <td>{html.escape(alert.description)}</td>
        </tr>
        """

    if not alert_rows:
        alert_rows = '<tr><td colspan="7">No alerts detected.</td></tr>'

    page = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>DNS Threat Analysis Report</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                background: #101827;
                color: #f1f5f9;
                margin: 0;
                padding: 30px;
            }}
            h1 {{ color: #38bdf8; }}
            .cards {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
                gap: 15px;
                margin: 25px 0;
            }}
            .card {{
                background: #1e293b;
                padding: 18px;
                border-radius: 10px;
            }}
            .card p {{ font-size: 28px; font-weight: bold; }}
            .stats {{
                background: #1e293b;
                padding: 20px;
                border-radius: 10px;
                margin-bottom: 25px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                background: #1e293b;
            }}
            th, td {{
                padding: 12px;
                text-align: left;
                border-bottom: 1px solid #334155;
            }}
            th {{ background: #334155; }}
            .critical {{ color: #f87171; font-weight: bold; }}
            .high {{ color: #fb923c; font-weight: bold; }}
            .medium {{ color: #facc15; font-weight: bold; }}
            .low {{ color: #4ade80; font-weight: bold; }}
            .table-wrap {{ overflow-x: auto; }}
        </style>
    </head>
    <body>
        <h1>DNS Threat Analysis Report</h1>
        <p>Generated: {html.escape(result.generated_at)}</p>

        <div class="stats">
            <h2>Analysis Summary</h2>
            <p>Total queries: {result.total_queries}</p>
            <p>Parsed queries: {result.parsed_queries}</p>
            <p>Invalid lines: {result.invalid_lines}</p>
            <p>Total alerts: {len(result.alerts)}</p>
            <p>Unique domains: {result.summary.get("unique_domains", 0)}</p>
            <p>Unique source IPs: {result.summary.get("unique_source_ips", 0)}</p>
        </div>

        <h2>Severity Distribution</h2>
        <div class="cards">{severity_cards}</div>

        <h2>Detected DNS Threats</h2>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Rule</th>
                        <th>Severity</th>
                        <th>Risk</th>
                        <th>Source IP</th>
                        <th>Events</th>
                        <th>Domains</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>{alert_rows}</tbody>
            </table>
        </div>
    </body>
    </html>
    """

    output_file.write_text(page, encoding="utf-8")

    return str(output_file)


def export_all(result: AnalysisResult, output_dir: str) -> dict[str, str]:
    return {
        "json": export_json(result, output_dir),
        "csv": export_csv(result, output_dir),
        "html": export_html(result, output_dir),
    }
