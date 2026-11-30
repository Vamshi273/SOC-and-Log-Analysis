import argparse

from .analyzer import analyze_dns_logs
from .reporter import export_all, export_csv, export_html, export_json


def main():
    parser = argparse.ArgumentParser(
        description="DNS Threat Analysis and Detection Tool"
    )

    parser.add_argument(
        "input",
        help="Path to the DNS log file",
    )

    parser.add_argument(
        "--output",
        default="reports",
        help="Directory for generated reports",
    )

    parser.add_argument(
        "--format",
        choices=["json", "csv", "html", "all"],
        default="all",
        help="Report format",
    )

    args = parser.parse_args()

    try:
        result = analyze_dns_logs(args.input)
    except OSError as error:
        parser.error(f"Unable to read input file: {error}")

    print("\n========== DNS THREAT ANALYSIS ==========")
    print(f"Total queries:   {result.total_queries}")
    print(f"Parsed queries:  {result.parsed_queries}")
    print(f"Invalid lines:   {result.invalid_lines}")
    print(f"Total alerts:    {len(result.alerts)}")
    print(f"Unique domains:  {result.summary['unique_domains']}")
    print(f"Source IPs:      {result.summary['unique_source_ips']}")

    print("\n========== SEVERITY SUMMARY ==========")

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        count = result.summary["severity_distribution"].get(severity, 0)
        print(f"{severity:<10} {count}")

    print("\n========== DETECTED ALERTS ==========")

    if not result.alerts:
        print("No suspicious DNS activity detected.")

    for alert in sorted(
        result.alerts,
        key=lambda item: item.risk_score,
        reverse=True,
    ):
        print(f"\n[{alert.severity}] {alert.rule_name}")
        print(f"Risk score: {alert.risk_score}/100")
        print(f"Source IP:  {alert.source_ip}")
        print(f"Events:     {alert.event_count}")
        print(f"Details:    {alert.description}")

        if alert.domains:
            print(f"Domains:    {', '.join(alert.domains[:10])}")

    print("\n========== REPORT GENERATION ==========")

    if args.format == "all":
        files = export_all(result, args.output)
    elif args.format == "json":
        files = {"json": export_json(result, args.output)}
    elif args.format == "csv":
        files = {"csv": export_csv(result, args.output)}
    else:
        files = {"html": export_html(result, args.output)}

    for report_format, file_path in files.items():
        print(f"{report_format.upper()} report: {file_path}")

    print("\nAnalysis completed successfully.")


if __name__ == "__main__":
    main()
