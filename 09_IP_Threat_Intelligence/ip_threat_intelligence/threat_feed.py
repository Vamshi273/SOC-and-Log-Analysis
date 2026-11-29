import json
from pathlib import Path

from ip_threat_intelligence.ip_utils import validate_ip


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def load_threat_feed(file_path):
    """Load and validate a local JSON threat intelligence feed."""
    path = Path(file_path)

    if not path.is_absolute():
        path = PROJECT_ROOT / path

    if not path.exists():
        raise FileNotFoundError(f"Threat feed not found: {path}")

    with path.open("r", encoding="utf-8-sig") as file:
        data = json.load(file)

    indicators = data.get("indicators")

    if not isinstance(indicators, list):
        raise ValueError("Threat feed must contain an indicators list")

    validated = []

    for index, indicator in enumerate(indicators):
        if not isinstance(indicator, dict):
            raise ValueError(f"Invalid indicator at index {index}")

        address = validate_ip(indicator.get("ip", ""))

        if address is None:
            raise ValueError(f"Invalid IP at indicator index {index}")

        try:
            confidence = int(indicator.get("confidence", 0))
        except (TypeError, ValueError):
            raise ValueError(
                f"Invalid confidence at indicator index {index}"
            )

        if not 0 <= confidence <= 100:
            raise ValueError(
                f"Confidence must be between 0 and 100 at index {index}"
            )

        category = str(indicator.get("category", "")).strip()
        description = str(indicator.get("description", "")).strip()

        if not category:
            raise ValueError(f"Missing category at indicator index {index}")

        validated.append({
            "ip": str(address),
            "category": category,
            "confidence": confidence,
            "description": description,
        })

    return validated


def match_ip(ip, indicators):
    """Find matching threat intelligence indicators for an IP."""
    address = validate_ip(ip)

    if address is None:
        return []

    normalized_ip = str(address)

    return [
        indicator
        for indicator in indicators
        if indicator["ip"] == normalized_ip
    ]


def get_ip_reputation(ip, indicators):
    """Return a local threat reputation summary for an IP."""
    matches = match_ip(ip, indicators)

    if not matches:
        return {
            "ip": ip,
            "is_listed": False,
            "confidence": 0,
            "categories": [],
            "matches": [],
        }

    return {
        "ip": str(validate_ip(ip)),
        "is_listed": True,
        "confidence": max(
            indicator["confidence"] for indicator in matches
        ),
        "categories": sorted({
            indicator["category"] for indicator in matches
        }),
        "matches": matches,
    }
