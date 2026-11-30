from datetime import timedelta

import pytest

from siem_correlation.models import (
    EventType,
    SecurityEvent,
    Severity,
)
from siem_correlation.rules import CorrelationRules
from siem_correlation.scoring import (
    calculate_risk_score,
    classify_severity,
)
from siem_correlation.correlator import SIEMCorrelator
from siem_correlation.reporter import IncidentReporter


def make_event(event_type, minute=0, **kwargs):
    return SecurityEvent(
        timestamp=f"2026-11-30T09:{minute:02d}:00Z",
        source="test_source",
        event_type=event_type,
        **kwargs,
    )


def brute_force_events(count=5):
    return [
        make_event(
            EventType.LOGIN_FAILURE,
            minute=i,
            username="analyst",
            source_ip="192.0.2.50",
        )
        for i in range(count)
    ]


def test_brute_force_detection():
    rules = CorrelationRules(brute_force_threshold=5)
    alerts = rules.detect_brute_force(brute_force_events())

    assert len(alerts) == 1
    assert alerts[0]["rule_name"] == "BRUTE_FORCE"
    assert len(alerts[0]["events"]) == 5


def test_no_brute_force_below_threshold():
    rules = CorrelationRules(brute_force_threshold=5)
    alerts = rules.detect_brute_force(brute_force_events(4))

    assert alerts == []


def test_success_after_repeated_failures():
    events = brute_force_events()
    events.append(
        make_event(
            EventType.LOGIN_SUCCESS,
            minute=6,
            username="analyst",
            source_ip="192.0.2.50",
        )
    )

    alerts = CorrelationRules().detect_success_after_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_name"] == "SUCCESS_AFTER_FAILURES"
    assert len(alerts[0]["events"]) == 6


def test_success_without_failures():
    event = make_event(
        EventType.LOGIN_SUCCESS,
        username="admin",
        source_ip="198.51.100.25",
    )

    alerts = CorrelationRules().detect_success_after_failures([event])

    assert alerts == []


def test_privilege_escalation_detection():
    event = make_event(
        EventType.PRIVILEGE_ESCALATION,
        username="analyst",
        hostname="WORKSTATION-01",
    )

    alerts = CorrelationRules().detect_privilege_escalation([event])

    assert len(alerts) == 1
    assert alerts[0]["rule_name"] == "PRIVILEGE_ESCALATION"


def test_suspicious_process_detection():
    event = make_event(
        EventType.PROCESS_EXECUTION,
        process_name="mimikatz.exe",
        hostname="WORKSTATION-01",
    )

    alerts = CorrelationRules().detect_suspicious_processes([event])

    assert len(alerts) == 1
    assert alerts[0]["rule_name"] == "SUSPICIOUS_PROCESS"


def test_normal_process_not_detected():
    event = make_event(
        EventType.PROCESS_EXECUTION,
        process_name="notepad.exe",
    )

    alerts = CorrelationRules().detect_suspicious_processes([event])

    assert alerts == []


def test_invalid_brute_force_threshold():
    with pytest.raises(ValueError):
        CorrelationRules(brute_force_threshold=1)


def test_invalid_correlation_window():
    with pytest.raises(ValueError):
        CorrelationRules(correlation_window_minutes=0)


def test_risk_score_calculation():
    assert calculate_risk_score("BRUTE_FORCE", 5) == 77
    assert calculate_risk_score("PRIVILEGE_ESCALATION", 1) == 90


def test_risk_score_cannot_exceed_100():
    assert calculate_risk_score("SUCCESS_AFTER_FAILURES", 20) == 100


def test_invalid_event_count():
    with pytest.raises(ValueError):
        calculate_risk_score("BRUTE_FORCE", 0)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (10, Severity.LOW),
        (40, Severity.MEDIUM),
        (69, Severity.MEDIUM),
        (70, Severity.HIGH),
        (89, Severity.HIGH),
        (90, Severity.CRITICAL),
        (100, Severity.CRITICAL),
    ],
)
def test_severity_classification(score, expected):
    assert classify_severity(score) == expected


def test_invalid_risk_score():
    with pytest.raises(ValueError):
        classify_severity(101)


def test_correlator_creates_incidents():
    events = brute_force_events()
    incidents = SIEMCorrelator().correlate(events)

    assert len(incidents) == 1
    assert incidents[0].rule_name == "BRUTE_FORCE"
    assert incidents[0].severity == Severity.HIGH


def test_incidents_sorted_by_risk():
    events = brute_force_events()
    events.append(
        make_event(
            EventType.PRIVILEGE_ESCALATION,
            minute=7,
            username="analyst",
        )
    )

    incidents = SIEMCorrelator().correlate(events)

    assert incidents
    assert incidents[0].risk_score >= incidents[-1].risk_score


def test_reporter_generates_all_formats(tmp_path):
    incidents = SIEMCorrelator().correlate(brute_force_events())
    reporter = IncidentReporter(tmp_path)

    generated = reporter.generate(incidents)

    assert set(generated) == {"json", "csv", "html"}

    for path in generated.values():
        assert path.exists()
        assert path.stat().st_size > 0


def test_reporter_empty_incidents(tmp_path):
    reporter = IncidentReporter(tmp_path)
    generated = reporter.generate([])

    assert len(generated) == 3
    assert all(path.exists() for path in generated.values())


def test_reporter_rejects_unknown_format(tmp_path):
    reporter = IncidentReporter(tmp_path)

    with pytest.raises(ValueError):
        reporter.generate([], formats=("xml",))


def test_html_report_escapes_untrusted_content(tmp_path):
    event = make_event(
        EventType.PRIVILEGE_ESCALATION,
        username="analyst",
        hostname="SERVER-01",
        description="<script>alert('xss')</script>",
    )

    incidents = SIEMCorrelator().correlate([event])
    incidents[0].description = "<script>alert('xss')</script>"
    reporter = IncidentReporter(tmp_path)
    path = reporter.write_html(incidents)

    content = path.read_text(encoding="utf-8")

    assert "<script>alert('xss')</script>" not in content
    assert "&lt;script&gt;" in content
