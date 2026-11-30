import argparse
import json
from pathlib import Path

from .baseline import create_baseline, load_baseline
from .monitor import compare_with_baseline
from .reporter import generate_reports


BASE_DIR = Path(__file__).resolve().parent.parent


def load_config():
    config_path = BASE_DIR / "config" / "fim_config.json"

    with config_path.open("r", encoding="utf-8-sig") as file:
        return json.load(file)


def resolve_path(value):
    path = Path(value)
    return path if path.is_absolute() else BASE_DIR / path


def create_initial_baseline(directory):
    config = load_config()

    baseline_path = resolve_path(config["baseline_file"])
    algorithm = config.get("algorithm", "sha256")

    baseline = create_baseline(
        directory=resolve_path(directory),
        baseline_file=baseline_path,
        algorithm=algorithm,
        exclude_directories=config.get("exclude_directories", []),
        exclude_files=config.get("exclude_files", [])
    )

    print("\nBaseline created successfully.")
    print(f"Files recorded: {baseline['total_files']}")
    print(f"Baseline: {baseline_path}")


def scan_directory(directory):
    config = load_config()

    baseline_path = resolve_path(config["baseline_file"])
    baseline = load_baseline(baseline_path)

    analysis = compare_with_baseline(
        directory=resolve_path(directory),
        baseline=baseline,
        exclude_directories=config.get("exclude_directories", []),
        exclude_files=config.get("exclude_files", [])
    )

    report_path = resolve_path(config.get("report_directory", "reports"))
    reports = generate_reports(analysis, report_path)

    print("\n========== FILE INTEGRITY MONITOR ==========")
    print(f"Directory: {analysis['root_directory']}")

    print("\nScan Summary:")

    for status, count in analysis["summary"].items():
        print(f"  {status}: {count}")

    print("\nGenerated Reports:")

    for name, path in reports.items():
        print(f"  {name}: {path}")

    print("\nScan completed successfully.")


def main():
    parser = argparse.ArgumentParser(
        description="File Integrity Monitoring Tool"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Create an initial file integrity baseline"
    )
    baseline_parser.add_argument(
        "-d", "--directory",
        required=True,
        help="Directory to monitor"
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="Compare files against the saved baseline"
    )
    scan_parser.add_argument(
        "-d", "--directory",
        required=True,
        help="Directory to scan"
    )

    args = parser.parse_args()

    try:
        if args.command == "baseline":
            create_initial_baseline(args.directory)
        elif args.command == "scan":
            scan_directory(args.directory)

    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
