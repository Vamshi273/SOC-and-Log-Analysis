import pytest

from ip_threat_intelligence.scoring import (
    load_scoring_config,
    calculate_risk_score,
    classify_severity,
    calculate_threat,
)


def test_load_scoring_config():
    config = load_scoring_config()

    assert "risk_thresholds" in config
    assert "detection_weights" in config


def test_empty_evidence_returns_zero():
    assert calculate_risk_score() == 0


def test_single_feed_confidence():
    assert calculate_risk_score(threat_feed_confidence=90) == 90


def test_score_stays_within_range():
    score = calculate_risk_score(
        abuse_confidence=100,
        malicious_reports=100,
        threat_feed_confidence=100,
    )

    assert score == 100


def test_invalid_confidence_is_rejected():
    with pytest.raises(ValueError):
        calculate_risk_score(abuse_confidence=150)


def test_negative_reports_are_rejected():
    with pytest.raises(ValueError):
        calculate_risk_score(malicious_reports=-1)


@pytest.mark.parametrize(
    "score,expected",
    [
        (0, "INFO"),
        (10, "LOW"),
        (30, "MEDIUM"),
        (60, "HIGH"),
        (85, "CRITICAL"),
    ],
)
def test_severity_classification(score, expected):
    assert classify_severity(score) == expected


def test_calculate_threat():
    result = calculate_threat(threat_feed_confidence=90)

    assert result["risk_score"] == 90
    assert result["severity"] == "CRITICAL"


def test_invalid_score_is_rejected():
    with pytest.raises(ValueError):
        classify_severity(101)
