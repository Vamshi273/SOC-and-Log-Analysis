import argparse
from pathlib import Path

from ip_threat_intelligence.analyzer import analyze_dataset
from ip_threat_intelligence.reporter import generate_reports


def main():
    parser = argparse.ArgumentParser(
        description="IP Threat Intelligence Analyzer"
    )

    parser.add_argument(
        "--dataset",
        default="datasets/sample_ip_events.csv",
        help="Path to IP event CSV dataset",
    )

    parser.add_argument(
        "--feed",
        default="config/threat_feed.json",
        help="Path to local threat intelligence feed",
    )

    parser.add_argument(
        "--config",
        default="config/detection_rules.json",
        help="Path to detection rules",
    )

    parser.add_argument(
        "--output",
        default="reports",
        help="Output directory for generated reports",
    )

    args = parser.parse_args()

    try:
        analysis = analyze_dataset(
            dataset_path=args.dataset,
            feed_path=args.feed,
            config_path=args.config,
        )

        reports = generate_reports(
            analysis,
            output_dir=args.output,
        )

        summary = analysis["summary"]

        print("\n========== IP THREAT INTELLIGENCE ==========")
        print(f"Total records: {summary['total_records']}")
        print(f"Invalid records: {summary['invalid_records']}")
        print(f"Unique IPs: {summary['unique_ips']}")
        print(f"Listed IPs: {summary['listed_ips']}")
        print(f"Unlisted IPs: {summary['unlisted_ips']}")

        print("\nSeverity Summary:")

        for severity, count in summary["severity_counts"].items():
            print(f"  {severity}: {count}")

        print("\nGenerated Reports:")

        for name, path in reports.items():
            print(f"  {name}: {path}")

        print("\nAnalysis completed successfully.")

    except (FileNotFoundError, ValueError, OSError) as error:
        print(f"\nError: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
