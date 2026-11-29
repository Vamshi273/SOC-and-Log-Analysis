from ip_threat_intelligence.analyzer import analyze_dataset


def test_analyzer_sample_dataset():
    result = analyze_dataset()

    assert result["summary"]["total_records"] == 5
    assert result["summary"]["invalid_records"] == 0
    assert result["summary"]["unique_ips"] == 4


def test_duplicate_ips_are_aggregated():
    result = analyze_dataset()

    target = next(
        item for item in result["results"]
        if item["ip"] == "198.51.100.25"
    )

    assert target["total_observations"] == 2
    assert target["total_event_count"] == 55


def test_known_ip_is_detected():
    result = analyze_dataset()

    target = next(
        item for item in result["results"]
        if item["ip"] == "198.51.100.25"
    )

    assert target["is_listed"] is True
    assert target["risk_score"] == 90
    assert target["severity"] == "CRITICAL"


def test_unknown_ip_is_not_listed():
    result = analyze_dataset()

    target = next(
        item for item in result["results"]
        if item["ip"] == "192.0.2.20"
    )

    assert target["is_listed"] is False
    assert target["risk_score"] == 0
    assert target["severity"] == "INFO"


def test_summary_severity_counts():
    result = analyze_dataset()

    counts = result["summary"]["severity_counts"]

    assert sum(counts.values()) == 4
    assert counts["CRITICAL"] == 1
    assert counts["INFO"] == 1


def test_analyzer_invalid_dataset(tmp_path):
    dataset = tmp_path / "invalid.csv"

    dataset.write_text(
        "ip,source,observed_at,event_type,count,notes\n"
        "invalid-ip,test,2026-11-28T10:00:00Z,dns,1,bad\n",
        encoding="utf-8",
    )

    result = analyze_dataset(dataset_path=dataset)

    assert result["summary"]["total_records"] == 0
    assert result["summary"]["invalid_records"] == 1
    assert result["summary"]["unique_ips"] == 0
