import pytest

from ip_threat_intelligence.ip_utils import validate_ip, classify_ip


def test_valid_ipv4():
    assert str(validate_ip("8.8.8.8")) == "8.8.8.8"


def test_valid_ipv6():
    assert str(validate_ip("2001:4860:4860::8888")) == (
        "2001:4860:4860::8888"
    )


def test_invalid_ip():
    assert validate_ip("999.999.999.999") is None


def test_invalid_text():
    assert validate_ip("not-an-ip") is None


def test_private_ip_classification():
    result = classify_ip("192.168.1.10")

    assert result["valid"] is True
    assert result["version"] == 4
    assert result["is_private"] is True


def test_public_ip_classification():
    result = classify_ip("8.8.8.8")

    assert result["valid"] is True
    assert result["is_global"] is True


def test_reserved_ip_classification():
    result = classify_ip("192.0.2.10")

    assert result["valid"] is True
    assert result["is_global"] is False


def test_invalid_ip_classification():
    result = classify_ip("invalid")

    assert result["valid"] is False
    assert result["version"] is None
