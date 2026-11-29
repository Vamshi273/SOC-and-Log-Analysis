import pytest

from ip_threat_intelligence.parser import parse_dataset

DATASET = "datasets/sample_ip_events.csv"


def test_parse_sample_dataset():
    valid, invalid = parse_dataset(DATASET)

    assert len(valid) == 5
    assert len(invalid) == 0


def test_ipv4_and_ipv6_parsing(tmp_path):
    file_path = tmp_path / "ips.csv"
    file_path.write_text(
        "ip,source,observed_at,event_type,count,notes\n"
        "8.8.8.8,test,2026-11-28T10:00:00Z,dns,1,IPv4\n"
        "2001:4860:4860::8888,test,2026-11-28T11:00:00Z,dns,2,IPv6\n",
        encoding="utf-8",
    )

    valid, invalid = parse_dataset(file_path)

    assert len(valid) == 2
    assert len(invalid) == 0
    assert valid[0]["ip_version"] == 4
    assert valid[1]["ip_version"] == 6


def test_invalid_ip_is_rejected(tmp_path):
    file_path = tmp_path / "invalid.csv"
    file_path.write_text(
        "ip,source,observed_at,event_type,count,notes\n"
        "999.999.999.999,test,2026-11-28T10:00:00Z,dns,1,bad IP\n",
        encoding="utf-8",
    )

    valid, invalid = parse_dataset(file_path)

    assert len(valid) == 0
    assert len(invalid) == 1


def test_invalid_timestamp_is_rejected(tmp_path):
    file_path = tmp_path / "timestamp.csv"
    file_path.write_text(
        "ip,source,observed_at,event_type,count,notes\n"
        "8.8.8.8,test,invalid-date,dns,1,bad timestamp\n",
        encoding="utf-8",
    )

    valid, invalid = parse_dataset(file_path)

    assert len(valid) == 0
    assert "timestamp" in invalid[0]["error"].lower()


def test_negative_count_is_rejected(tmp_path):
    file_path = tmp_path / "count.csv"
    file_path.write_text(
        "ip,source,observed_at,event_type,count,notes\n"
        "8.8.8.8,test,2026-11-28T10:00:00Z,dns,-1,negative\n",
        encoding="utf-8",
    )

    valid, invalid = parse_dataset(file_path)

    assert len(valid) == 0
    assert "negative" in invalid[0]["error"].lower()


def test_duplicate_ips_are_preserved_by_parser():
    valid, invalid = parse_dataset(DATASET)

    duplicate_records = [
        record for record in valid
        if record["ip"] == "198.51.100.25"
    ]

    assert len(duplicate_records) == 2
    assert len(invalid) == 0


def test_missing_file_raises_error():
    with pytest.raises(FileNotFoundError):
        parse_dataset("datasets/missing.csv")


def test_missing_columns_are_rejected(tmp_path):
    file_path = tmp_path / "missing_columns.csv"
    file_path.write_text(
        "ip,source,event_type\n"
        "8.8.8.8,test,dns\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Missing required columns"):
        parse_dataset(file_path)
