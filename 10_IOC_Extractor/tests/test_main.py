import pytest

from ioc_extractor.main import run_analysis


def test_complete_analysis_pipeline(tmp_path):
    input_file = tmp_path / "security.log"
    output_dir = tmp_path / "reports"

    input_file.write_text(
        """
        Connection from 8.8.8.8
        Suspicious domain malware-example.com
        Contact admin@example.com
        """,
        encoding="utf-8",
    )

    result = run_analysis(input_file, output_dir)

    assert result["analysis"]["summary"]["total_indicators"] >= 3
    assert result["reports"]["total_reports"] == 2
    assert (output_dir / "ioc_analysis.json").exists()
    assert (output_dir / "ioc_analysis.csv").exists()


def test_missing_input_file(tmp_path):
    missing_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        run_analysis(missing_file)


def test_empty_input_file(tmp_path):
    input_file = tmp_path / "empty.log"
    output_dir = tmp_path / "reports"

    input_file.write_text("", encoding="utf-8")

    result = run_analysis(input_file, output_dir)

    assert result["analysis"]["summary"]["total_indicators"] == 0
    assert result["analysis"]["summary"]["suspicious_indicators"] == 0
    assert (output_dir / "ioc_analysis.json").exists()


def test_custom_output_directory(tmp_path):
    input_file = tmp_path / "events.log"
    output_dir = tmp_path / "custom" / "output"

    input_file.write_text("Connection from 8.8.8.8", encoding="utf-8")

    result = run_analysis(input_file, output_dir)

    assert result["reports"]["total_reports"] == 2
    assert output_dir.exists()
