import argparse
import sys

from .correlator import SIEMCorrelator
from .parser import EventParser
from .reporter import IncidentReporter
from .rules import CorrelationRules


def build_parser():
    parser = argparse.ArgumentParser(
        description="SIEM Log Correlation and Incident Detection"
    )

    parser.add_argument(
        "files",
        nargs="+",
        help="JSON or CSV security event files",
    )

    parser.add_argument(
        "--output",
        default="reports",
        help="Report output directory",
    )

    parser.add_argument(
        "--format",
        choices=["json", "csv", "html", "all"],
        default="all",
        help="Report format",
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed login threshold for brute-force detection",
    )

    parser.add_argument(
        "--window",
        type=int,
        default=10,
        help="Correlation window in minutes",
    )

    return parser


def main():
    args = build_parser().parse_args()

    try:
        rules = CorrelationRules(
            brute_force_threshold=args.threshold,
            correlation_window_minutes=args.window,
        )
    except ValueError as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        return 2

    event_parser = EventParser()
    events = event_parser.parse_files(args.files)

    print("\n========== SIEM LOG CORRELATION ==========")
    print(f"Events loaded: {len(events)}")

    if event_parser.errors:
        print(f"Parsing errors: {len(event_parser.errors)}")
        for error in event_parser.errors:
            print(f"  - {error}")

    if not events:
        print("No valid security events were loaded.")
        return 1

    correlator = SIEMCorrelator(rules=rules)
    incidents = correlator.correlate(events)

    print(f"Incidents detected: {len(incidents)}")

    for incident in incidents:
        print(
            f"[{incident.severity.value}] "
            f"{incident.title} | "
            f"Risk: {incident.risk_score} | "
            f"Events: {len(incident.events)}"
        )

    formats = (
        ("json", "csv", "html")
        if args.format == "all"
        else (args.format,)
    )

    reporter = IncidentReporter(args.output)
    generated = reporter.generate(incidents, formats)

    print("\nGenerated reports:")
    for report_format, path in generated.items():
        print(f"  {report_format.upper()}: {path}")

    print("\nSIEM analysis completed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())