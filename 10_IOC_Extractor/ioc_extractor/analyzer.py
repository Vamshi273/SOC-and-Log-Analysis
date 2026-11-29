import json
from pathlib import Path
from urllib.parse import urlsplit

from .validators import classify_ip


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES = PROJECT_ROOT / "config" / "detection_rules.json"


def load_rules(config_path=None):
    """Load detection rules from JSON."""
    path = Path(config_path) if config_path else DEFAULT_RULES

    if not path.is_absolute():
        path = PROJECT_ROOT / path

    with path.open("r", encoding="utf-8-sig") as file:
        return json.load(file)


def calculate_severity(score, thresholds):
    """Convert a risk score into a severity classification."""
    if score >= thresholds["critical"]:
        return "CRITICAL"
    if score >= thresholds["high"]:
        return "HIGH"
    if score >= thresholds["medium"]:
        return "MEDIUM"
    if score >= thresholds["low"]:
        return "LOW"
    return "INFO"


def analyze_iocs(iocs, config_path=None):
    """Analyze extracted IOCs and produce risk assessments."""
    rules = load_rules(config_path)
    thresholds = rules["risk_thresholds"]

    keywords = [
        keyword.lower()
        for keyword in rules.get("suspicious_keywords", [])
    ]

    extensions = [
        extension.lower()
        for extension in rules.get("suspicious_extensions", [])
    ]

    findings = []

    for category, indicators in iocs.items():
        for indicator in indicators:
            value = (
                indicator["value"]
                if isinstance(indicator, dict)
                else indicator
            )

            score = 0
            reasons = []
            metadata = {}

            searchable_value = value.lower()

            if category == "ipv4" or category == "ipv6":
                classification = classify_ip(value)
                metadata["ip_classification"] = classification

                if classification == "PUBLIC":
                    reasons.append("Publicly routable IP address")
                elif classification == "PRIVATE":
                    reasons.append("Private IP address")
                elif classification == "RESERVED":
                    reasons.append("Reserved or special-purpose IP address")

            elif category == "domains":
                matched = [
                    keyword for keyword in keywords
                    if keyword in searchable_value
                ]

                if matched:
                    score += 60
                    reasons.append(
                        "Suspicious domain keywords: " + ", ".join(matched)
                    )

            elif category == "urls":
                parsed = urlsplit(value)
                hostname = (parsed.hostname or "").lower()
                path = parsed.path.lower()

                matched_keywords = [
                    keyword for keyword in keywords
                    if keyword in searchable_value
                ]

                if matched_keywords:
                    score += 60
                    reasons.append(
                        "Suspicious URL keywords: "
                        + ", ".join(matched_keywords)
                    )

                matched_extensions = [
                    extension for extension in extensions
                    if path.endswith(extension)
                ]

                if matched_extensions:
                    score += 30
                    reasons.append(
                        "Suspicious URL file extension: "
                        + ", ".join(matched_extensions)
                    )

                metadata["hostname"] = hostname

            elif category == "emails":
                local_part, domain = value.rsplit("@", 1)
                matched = [
                    keyword for keyword in keywords
                    if keyword in searchable_value
                ]

                if matched:
                    score += 50
                    reasons.append(
                        "Suspicious email keywords: "
                        + ", ".join(matched)
                    )

                metadata["domain"] = domain
                metadata["local_part"] = local_part

            elif category == "hashes":
                metadata["hash_type"] = indicator["type"]
                reasons.append(
                    "Hash extracted; reputation requires external intelligence"
                )

            score = min(score, 100)
            severity = calculate_severity(score, thresholds)

            findings.append({
                "type": category,
                "value": value,
                "risk_score": score,
                "severity": severity,
                "suspicious": score >= thresholds["medium"],
                "reasons": reasons,
                "metadata": metadata,
            })

    summary = {
        "total_indicators": len(findings),
        "suspicious_indicators": sum(
            1 for item in findings if item["suspicious"]
        ),
        "severity_counts": {
            level: sum(
                1 for item in findings if item["severity"] == level
            )
            for level in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
        },
    }

    return {
        "summary": summary,
        "findings": findings,
    }
