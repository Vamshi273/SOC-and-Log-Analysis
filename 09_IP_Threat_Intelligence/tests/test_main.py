import sys

from ip_threat_intelligence.main import main


def test_cli_generates_reports(tmp_path, monkeypatch, capsys):
    output_dir = tmp_path / "custom_reports"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ip-threat-intelligence",
            "--output",
            str(output_dir),
        ],
    )

    main()

    output = capsys.readouterr().out

    assert "Analysis completed successfully." in output
    assert (output_dir / "ip_analysis.csv").exists()
    assert (output_dir / "ip_threat_alerts.csv").exists()
    assert (output_dir / "ip_analysis.json").exists()


def test_cli_handles_missing_dataset(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ip-threat-intelligence",
            "--dataset",
            str(tmp_path / "missing.csv"),
        ],
    )

    try:
        main()
    except SystemExit as error:
        assert error.code == 1

    output = capsys.readouterr().out
    assert "Dataset not found" in output
