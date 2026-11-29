import json
import pytest

from ip_threat_intelligence.threat_feed import (
    load_threat_feed,
    match_ip,
    get_ip_reputation,
)


FEED_PATH = "config/threat_feed.json"


def test_load_sample_threat_feed():
    indicators = load_threat_feed(FEED_PATH)

    assert len(indicators) == 3


def test_match_known_ip():
    indicators = load_threat_feed(FEED_PATH)

    matches = match_ip("198.51.100.25", indicators)

    assert len(matches) == 1
    assert matches[0]["category"] == "brute_force"


def test_unknown_ip_has_no_match():
    indicators = load_threat_feed(FEED_PATH)

    assert match_ip("8.8.8.8", indicators) == []


def test_reputation_for_listed_ip():
    indicators = load_threat_feed(FEED_PATH)

    result = get_ip_reputation("198.51.100.25", indicators)

    assert result["is_listed"] is True
    assert result["confidence"] == 90


def test_reputation_for_unknown_ip():
    indicators = load_threat_feed(FEED_PATH)

    result = get_ip_reputation("8.8.8.8", indicators)

    assert result["is_listed"] is False
    assert result["confidence"] == 0


def test_invalid_ip_has_no_match():
    indicators = load_threat_feed(FEED_PATH)

    assert match_ip("invalid-ip", indicators) == []


def test_invalid_confidence_is_rejected(tmp_path):
    feed = {
        "indicators": [
            {
                "ip": "8.8.8.8",
                "category": "test",
                "confidence": 150,
                "description": "Invalid confidence",
            }
        ]
    }

    file_path = tmp_path / "invalid_feed.json"
    file_path.write_text(json.dumps(feed), encoding="utf-8")

    with pytest.raises(ValueError, match="Confidence"):
        load_threat_feed(file_path)


def test_missing_feed_raises_error():
    with pytest.raises(FileNotFoundError):
        load_threat_feed("config/missing_feed.json")
