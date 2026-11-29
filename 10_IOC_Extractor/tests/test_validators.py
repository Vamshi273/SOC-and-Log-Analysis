import pytest

from ioc_extractor.validators import (
    validate_ip,
    classify_ip,
    validate_domain,
    validate_url,
    validate_email,
    identify_hash,
    validate_hash,
)


@pytest.mark.parametrize("value", [
    "192.168.1.1",
    "8.8.8.8",
    "2001:4860:4860::8888",
    "2001:db8::1",
])
def test_valid_ip(value):
    assert validate_ip(value)


@pytest.mark.parametrize("value", [
    "999.999.999.999",
    "not-an-ip",
    "",
    "192.168.1",
])
def test_invalid_ip(value):
    assert not validate_ip(value)


def test_ip_classification():
    assert classify_ip("192.168.1.1") == "PRIVATE"
    assert classify_ip("127.0.0.1") == "LOOPBACK"
    assert classify_ip("8.8.8.8") == "PUBLIC"
    assert classify_ip("invalid") == "INVALID"


@pytest.mark.parametrize("value", [
    "example.com",
    "google.com",
    "sub.example.org",
])
def test_valid_domain(value):
    assert validate_domain(value)


@pytest.mark.parametrize("value", [
    "invalid",
    "-example.com",
    "example..com",
    "",
])
def test_invalid_domain(value):
    assert not validate_domain(value)


@pytest.mark.parametrize("value", [
    "https://example.com",
    "http://google.com/path",
    "https://192.0.2.10/path",
])
def test_valid_url(value):
    assert validate_url(value)


@pytest.mark.parametrize("value", [
    "ftp://example.com",
    "javascript:alert(1)",
    "https://",
    "https://user:pass@example.com",
    "not-a-url",
])
def test_invalid_url(value):
    assert not validate_url(value)


@pytest.mark.parametrize("value", [
    "admin@example.com",
    "security.alert@example.org",
])
def test_valid_email(value):
    assert validate_email(value)


@pytest.mark.parametrize("value", [
    "invalid-email",
    "@example.com",
    "admin@invalid",
    "admin..user@example.com",
])
def test_invalid_email(value):
    assert not validate_email(value)


def test_hash_identification():
    assert identify_hash("d41d8cd98f00b204e9800998ecf8427e") == "MD5"
    assert identify_hash("da39a3ee5e6b4b0d3255bfef95601890afd80709") == "SHA1"
    assert identify_hash(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ) == "SHA256"


def test_invalid_hash():
    assert identify_hash("invalid") is None
    assert not validate_hash("invalid")
@pytest.mark.parametrize("value", [
    "192.0.2.10",
    "198.51.100.25",
    "203.0.113.50",
    "2001:db8::1",
])
def test_documentation_ips_are_reserved(value):
    assert classify_ip(value) == "RESERVED"


def test_private_ip_classification():
    assert classify_ip("192.168.1.25") == "PRIVATE"


def test_public_ip_classification():
    assert classify_ip("8.8.8.8") == "PUBLIC"
