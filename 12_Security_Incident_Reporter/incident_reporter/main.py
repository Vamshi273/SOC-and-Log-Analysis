import argparse
import json
from pathlib import Path

from .models import (
    Incident,
    IncidentCategory,
    IncidentStatus,
    Severity,
)
from .manager import IncidentManager
from .reporter import IncidentReporter


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = BASE_DIR / "datasets" / "incidents.json"
REPORT_DIR = BASE_DIR / "reports"


def load_manager() -> IncidentManager:
    manager = IncidentManager()

    if DATA_FILE.exists():
        records = json.loads(DATA_FILE.read_text(encoding="utf-8"))
        manager.import_data(records)

    return manager


def save_manager(manager: IncidentManager) -> None:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    DATA_FILE.write_text(
        json.dumps(manager.export_data(), indent=4, ensure_ascii=False),
        encoding="utf-8",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Security Incident Reporter",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    create = subparsers.add_parser("create", help="Create a security incident")
    create.add_argument("--title", required=True)
    create.add_argument("--description", required=True)
    create.add_argument("--category", required=True, choices=[x.value for x in IncidentCategory])
    create.add_argument("--severity", required=True, choices=[x.value for x in Severity])
    create.add_argument("--reported-by", required=True)
    create.add_argument("--asset", action="append", default=[])
    create.add_argument("--assigned-to")

    listing = subparsers.add_parser("list", help="List security incidents")
    listing.add_argument("--severity", choices=[x.value for x in Severity])
    listing.add_argument("--status", choices=[x.value for x in IncidentStatus])
    listing.add_argument("--category", choices=[x.value for x in IncidentCategory])

    update = subparsers.add_parser("update", help="Update incident status")
    update.add_argument("--id", required=True)
    update.add_argument("--status", required=True, choices=[x.value for x in IncidentStatus])
    update.add_argument("--performed-by", required=True)
    update.add_argument("--details", default="")

    assign = subparsers.add_parser("assign", help="Assign an incident")
    assign.add_argument("--id", required=True)
    assign.add_argument("--assigned-to", required=True)
    assign.add_argument("--performed-by", required=True)

    report = subparsers.add_parser("report", help="Export incident reports")
    report.add_argument("--format", required=True, choices=["json", "csv", "html", "all"])

    stats = subparsers.add_parser("stats", help="Display incident statistics")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    manager = load_manager()

    try:
        if args.command == "create":
            incident = Incident(
                title=args.title,
                description=args.description,
                category=IncidentCategory(args.category),
                severity=Severity(args.severity),
                reported_by=args.reported_by,
                affected_assets=args.asset,
                assigned_to=args.assigned_to,
            )
            manager.create_incident(incident)
            save_manager(manager)

            print("Incident created successfully.")
            print(f"Incident ID: {incident.incident_id}")

        elif args.command == "list":
            incidents = manager.search_incidents(
                severity=args.severity,
                status=args.status,
                category=args.category,
            )

            if not incidents:
                print("No incidents found.")
                return

            for item in incidents:
                print(
                    f"{item.incident_id} | {item.severity.value} | "
                    f"{item.status.value} | {item.category.value} | "
                    f"{item.title}"
                )

        elif args.command == "update":
            incident = manager.update_status(
                args.id,
                args.status,
                args.performed_by,
                args.details or None,
            )
            save_manager(manager)
            print(f"Incident status updated: {incident.status.value}")

        elif args.command == "assign":
            manager.assign_incident(
                args.id,
                args.assigned_to,
                args.performed_by,
            )
            save_manager(manager)
            print("Incident assigned successfully.")

        elif args.command == "report":
            reporter = IncidentReporter(REPORT_DIR)
            incidents = manager.list_incidents()

            formats = ["json", "csv", "html"] if args.format == "all" else [args.format]

            for output_format in formats:
                export = getattr(reporter, f"export_{output_format}")
                path = export(incidents)
                print(f"{output_format.upper()} report: {path}")

        elif args.command == "stats":
            print(json.dumps(manager.statistics(), indent=4))

    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
