from datetime import datetime, timedelta

from dns_threat_analysis.models import DNSQuery
from dns_threat_analysis.parser import parse_dns_line
from dns_threat_analysis.rules import (
    detect_suspicious_tlds,
    detect_dga_domains,
    detect_dns_tunneling,
    detect_high_volume_queries,
    detect_nxdomain_spikes,
)
from dns_threat_analysis.scoring import (
    calculate_risk_score,
    classify_severity,
)
from dns_threat_analysis.analyzer import analyze_dns_logs
from dns_threat_analysis.reporter import export_all


def make_query(
    timestamp,
    source_ip="192.168.1.10",
    domain="example.com",
    response_code="NOERROR",
    response_size=100,
):
    return DNSQuery(
        timestamp=timestamp,
        source_ip=source_ip,
        query=domain,
        query_type="A",
        response_code=response_code,
        response_size=response_size,
        ttl=300,
    )


def test_parse_valid_dns_line():
    line = (
        "2026-11-30T09:00:00|192.168.1.10|google.com|"
        "A|NOERROR|120|300"
    )

    query = parse_dns_line(line)

    assert query.source_ip == "192.168.1.10"
    assert query.normalized_domain == "google.com"
    assert query.query_type == "A"


def test_parse_invalid_dns_line():
    import pytest

    with pytest.raises(ValueError):
        parse_dns_line("INVALID_RECORD")


def test_detect_suspicious_tld():
    query = make_query(
        datetime(2026, 11, 30, 9, 0),
        domain="malicious-download.xyz",
    )

    alerts = detect_suspicious_tlds([query])

    assert len(alerts) == 1
    assert alerts[0].severity == "MEDIUM"


def test_detect_dga_domain():
    query = make_query(
        datetime(2026, 11, 30, 9, 0),
        domain="a8f3k9m2q7x5v1n6b4c0z8p2.net",
    )

    alerts = detect_dga_domains([query])

    assert len(alerts) == 1
    assert alerts[0].rule_name == "DGA-like Domain"


def test_detect_dns_tunneling():
    domains = [
        "dGhpcy1pcy1hLWxvbmcLXN1YnRlc3QxMjM0NTY3ODkw.example.com",
        "Y29uZmlndXJhdGlvbi1kYXRhLXNlZ21lbnQtMDAxMjM0NTY3ODkw.example.com",
        "c2VjdXJpdHktdGVsZW1ldHJ5LXBheWxvYWQtMDAxMjM0NTY3ODkw.example.com",
    ]

    queries = [
        make_query(
            datetime(2026, 11, 30, 9, 0) + timedelta(seconds=i * 10),
            source_ip="192.168.1.30",
            domain=domain,
        )
        for i, domain in enumerate(domains)
    ]

    alerts = detect_dns_tunneling(queries)

    assert len(alerts) == 1
    assert alerts[0].event_count == 3


def test_detect_high_volume_queries():
    queries = [
        make_query(
            datetime(2026, 11, 30, 9, 0) + timedelta(seconds=i * 3),
            source_ip="192.168.1.40",
        )
        for i in range(55)
    ]

    alerts = detect_high_volume_queries(queries)

    assert len(alerts) == 1
    assert alerts[0].event_count == 55


def test_detect_nxdomain_spike():
    queries = [
        make_query(
            datetime(2026, 11, 30, 9, 0) + timedelta(seconds=i),
            source_ip="192.168.1.50",
            domain=f"unknown-{i}.example.test",
            response_code="NXDOMAIN",
        )
        for i in range(12)
    ]

    alerts = detect_nxdomain_spikes(queries)

    assert len(alerts) == 1
    assert alerts[0].event_count == 12


def test_risk_scoring():
    query = make_query(datetime(2026, 11, 30, 9, 0))
    alerts = detect_suspicious_tlds([
        make_query(
            query.timestamp,
            domain="malicious.xyz",
        )
    ])

    score = calculate_risk_score(alerts[0])

    assert score > 0
    assert score <= 100


def test_severity_classification():
    assert classify_severity(90) == "CRITICAL"
    assert classify_severity(70) == "HIGH"
    assert classify_severity(40) == "MEDIUM"
    assert classify_severity(20) == "LOW"


def test_full_analysis_and_reports(tmp_path):
    log_file = tmp_path / "dns.log"

    log_file.write_text(
        "2026-11-30T09:00:00|192.168.1.10|google.com|"
        "A|NOERROR|120|300\n"
        "INVALID_RECORD\n",
        encoding="utf-8",
    )

    result = analyze_dns_logs(str(log_file))

    assert result.total_queries == 2
    assert result.parsed_queries == 1
    assert result.invalid_lines == 1

    reports = export_all(result, str(tmp_path / "reports"))

    assert len(reports) == 3

    for report in reports.values():
        from pathlib import Path
        assert Path(report).exists()
