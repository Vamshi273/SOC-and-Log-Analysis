import pytest

from ioc_extractor.extractors import extract_iocs


def test_extract_all_ioc_categories():
    text = """
    Server IP: 8.8.8.8
    IPv6: 2001:4860::8888
    Domain: malware.example.net
    URL: https://phishing.example.org/login
    Email: admin@example.com
    MD5: d41d8cd98f00b204e9800998ecf8427e
    SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709
    SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    """

    result = extract_iocs(text)

    assert "8.8.8.8" in result["ipv4"]
    assert "2001:4860::8888" in result["ipv6"]
    assert "malware.example.net" in result["domains"]
    assert "https://phishing.example.org/login" in result["urls"]
    assert "admin@example.com" in result["emails"]
    assert len(result["hashes"]) == 3


def test_duplicate_indicators_are_removed():
    text = """
    8.8.8.8
    8.8.8.8
    malware.example.net
    malware.example.net
    """

    result = extract_iocs(text)

    assert result["ipv4"].count("8.8.8.8") == 1
    assert result["domains"].count("malware.example.net") == 1


def test_duplicate_hashes_are_removed():
    value = "d41d8cd98f00b204e9800998ecf8427e"

    result = extract_iocs(f"{value} {value}")

    assert len(result["hashes"]) == 1
    assert result["hashes"][0]["type"] == "MD5"


def test_invalid_indicators_are_rejected():
    text = """
    Invalid IP: 999.999.999.999
    Invalid email: admin@invalid
    Invalid URL: ftp://example.com
    """

    result = extract_iocs(text)

    assert "999.999.999.999" not in result["ipv4"]
    assert "admin@invalid" not in result["emails"]
    assert len(result["urls"]) == 0


def test_empty_input():
    result = extract_iocs("")

    assert all(len(values) == 0 for values in result.values())


def test_invalid_input_type():
    with pytest.raises(TypeError):
        extract_iocs(None)


def test_url_hostname_not_added_as_domain():
    result = extract_iocs("https://malware.example.org/download")

    assert "https://malware.example.org/download" in result["urls"]
    assert "malware.example.org" not in result["domains"]
def test_domain_inside_url_path_is_not_extracted():
    result = extract_iocs(
        "Download https://files.example.net/payload.exe "
        "and visit example.com"
    )

    assert result["urls"] == [
        "https://files.example.net/payload.exe"
    ]
    assert "payload.exe" not in result["domains"]
    assert "files.example.net" not in result["domains"]
    assert "example.com" in result["domains"]
