import argparse
from pathlib import Path

from .extractors import extract_iocs
from .analyzer import analyze_iocs
from .reporter import generate_reports


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def run_analysis(input_file, output_dir=None):
    """Run the complete IOC extraction and analysis pipeline."""
    input_path = Path(input_file)

    if not input_path.is_absolute():
        input_path = PROJECT_ROOT / input_path

    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    text = input_path.read_text(encoding="utf-8-sig", errors="replace")

    print("\n========== IOC EXTRACTOR ==========")
    print(f"Input file: {input_path.name}")

    iocs = extract_iocs(text)
    analysis = analyze_iocs(iocs)
    reports = generate_reports(analysis, output_dir)

    print("\nIOC Extraction Summary:")

    for category, indicators in iocs.items():
        print(f"  {category.upper()}: {len(indicators)}")

    summary = analysis["summary"]

    print("\nAnalysis Summary:")
    print(f"  Total indicators: {summary['total_indicators']}")
    print(f"  Suspicious indicators: {summary['suspicious_indicators']}")

    print("\nSeverity Summary:")

    for severity, count in summary["severity_counts"].items():
        print(f"  {severity}: {count}")

    print("\nGenerated Reports:")

    for report_type, report_path in reports.items():
        if report_type != "total_reports":
            print(f"  {report_type}: {report_path}")

    print("\nAnalysis completed successfully.")

    return {
        "iocs": iocs,
        "analysis": analysis,
        "reports": reports,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Extract and analyze Indicators of Compromise (IOCs)."
    )

    parser.add_argument(
        "-i",
        "--input",
        default="datasets/sample_security_events.txt",
        help="Path to the input security log file.",
    )

    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Directory for generated reports.",
    )

    args = parser.parse_args()

    try:
        run_analysis(args.input, args.output)
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
