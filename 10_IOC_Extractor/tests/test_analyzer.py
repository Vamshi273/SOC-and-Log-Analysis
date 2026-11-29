from ioc_extractor.analyzer import (
    analyze_iocs,
    calculate_severity,
)


def test_severity_classification():
    thresholds = {
        "low": 1,
        "medium": 30,
        "high": 60,
        "critical": 85,
    }

    assert calculate_severity(0, thresholds) == "INFO"
    assert calculate_severity(20, thresholds) == "LOW"
    assert calculate_severity(45, thresholds) == "MEDIUM"
    assert calculate_severity(70, thresholds) == "HIGH"
    assert calculate_severity(90, thresholds) == "CRITICAL"


def test_suspicious_domain_detection():
    iocs = {
        "domains": ["malware-example.com"],
        "ipv4": [],
        "ipv6": [],
        "urls": [],
        "emails": [],
        "hashes": [],
    }

    result = analyze_iocs(iocs)

    finding = result["findings"][0]

    assert finding["suspicious"] is True
    assert finding["severity"] == "HIGH"
    assert finding["risk_score"] == 60


def test_suspicious_url_detection():
    iocs = {
        "domains": [],
        "ipv4": [],
        "ipv6": [],
        "urls": ["https://files.example.com/payload.exe"],
        "emails": [],
        "hashes": [],
    }

    result = analyze_iocs(iocs)
    finding = result["findings"][0]

    assert finding["risk_score"] == 30
    assert finding["severity"] == "MEDIUM"
    assert finding["suspicious"] is True


def test_private_ip_classification():
    iocs = {
        "domains": [],
        "ipv4": ["192.168.1.10"],
        "ipv6": [],
        "urls": [],
        "emails": [],
        "hashes": [],
    }

    result = analyze_iocs(iocs)
    finding = result["findings"][0]

    assert finding["metadata"]["ip_classification"] == "PRIVATE"
    assert finding["severity"] == "INFO"


def test_public_ip_classification():
    iocs = {
        "domains": [],
        "ipv4": ["8.8.8.8"],
        "ipv6": [],
        "urls": [],
        "emails": [],
        "hashes": [],
    }

    result = analyze_iocs(iocs)
    finding = result["findings"][0]

    assert finding["metadata"]["ip_classification"] == "PUBLIC"


def test_hash_metadata():
    iocs = {
        "domains": [],
        "ipv4": [],
        "ipv6": [],
        "urls": [],
        "emails": [],
        "hashes": [
            {
                "value": "d41d8cd98f00b204e9800998ecf8427e",
                "type": "MD5",
            }
        ],
    }

    result = analyze_iocs(iocs)
    finding = result["findings"][0]

    assert finding["metadata"]["hash_type"] == "MD5"
    assert finding["severity"] == "INFO"


def test_analysis_summary():
    iocs = {
        "domains": ["malware-example.com", "example.com"],
        "ipv4": ["8.8.8.8"],
        "ipv6": [],
        "urls": ["https://files.example.com/payload.exe"],
        "emails": [],
        "hashes": [],
    }

    result = analyze_iocs(iocs)
    summary = result["summary"]

    assert summary["total_indicators"] == 4
    assert summary["suspicious_indicators"] == 2
    assert sum(summary["severity_counts"].values()) == 4


def test_empty_analysis():
    iocs = {
        "domains": [],
        "ipv4": [],
        "ipv6": [],
        "urls": [],
        "emails": [],
        "hashes": [],
    }

    result = analyze_iocs(iocs)

    assert result["summary"]["total_indicators"] == 0
    assert result["summary"]["suspicious_indicators"] == 0
