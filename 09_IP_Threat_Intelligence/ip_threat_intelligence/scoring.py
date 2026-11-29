import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def load_scoring_config(file_path="config/detection_rules.json"):
    """Load and validate threat scoring configuration."""
    path = Path(file_path)

    if not path.is_absolute():
        path = PROJECT_ROOT / path

    if not path.exists():
        raise FileNotFoundError(f"Configuration not found: {path}")

    with path.open("r", encoding="utf-8-sig") as file:
        config = json.load(file)

    thresholds = config.get("risk_thresholds", {})
    weights = config.get("detection_weights", {})

    required_thresholds = {"low", "medium", "high", "critical"}
    required_weights = {
        "abuse_confidence",
        "malicious_reports",
        "threat_feed_match",
    }

    if not required_thresholds.issubset(thresholds):
        raise ValueError("Missing risk severity thresholds")

    if not required_weights.issubset(weights):
        raise ValueError("Missing detection weights")

    values = [thresholds[key] for key in required_thresholds]

    if any(
        not isinstance(value, (int, float)) or isinstance(value, bool)
        or not 0 <= value <= 100
        for value in values
    ):
        raise ValueError("Thresholds must be between 0 and 100")

    if not (
        thresholds["low"] < thresholds["medium"]
        < thresholds["high"] < thresholds["critical"]
    ):
        raise ValueError("Risk thresholds must be strictly increasing")

    weight_values = list(weights.values())

    if any(
        not isinstance(value, (int, float)) or isinstance(value, bool)
        or value < 0
        for value in weight_values
    ):
        raise ValueError("Detection weights must be non-negative")

    if sum(weight_values) <= 0:
        raise ValueError("At least one detection weight must be positive")

    return config


def calculate_risk_score(
    abuse_confidence=None,
    malicious_reports=None,
    threat_feed_confidence=None,
    config=None,
):
    """Calculate a weighted risk score using available evidence."""
    if config is None:
        config = load_scoring_config()

    weights = config["detection_weights"]

    evidence = {
        "abuse_confidence": abuse_confidence,
        "malicious_reports": malicious_reports,
        "threat_feed_match": threat_feed_confidence,
    }

    normalized = {}

    for key, value in evidence.items():
        if value is None:
            continue

        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{key} must be numeric")

        if value < 0:
            raise ValueError(f"{key} cannot be negative")

        if key == "malicious_reports":
            value = min((value / 100) * 100, 100)

        if not 0 <= value <= 100:
            raise ValueError(f"{key} must be between 0 and 100")

        normalized[key] = value

    if not normalized:
        return 0

    active_weight = sum(weights[key] for key in normalized)

    if active_weight <= 0:
        return 0

    weighted_score = sum(
        normalized[key] * weights[key]
        for key in normalized
    ) / active_weight

    return round(max(0, min(weighted_score, 100)), 2)


def classify_severity(score, config=None):
    """Classify a numeric risk score into a severity level."""
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError("Risk score must be numeric")

    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100")

    if config is None:
        config = load_scoring_config()

    thresholds = config["risk_thresholds"]

    if score == 0:
        return "INFO"
    if score >= thresholds["critical"]:
        return "CRITICAL"
    if score >= thresholds["high"]:
        return "HIGH"
    if score >= thresholds["medium"]:
        return "MEDIUM"
    if score >= thresholds["low"]:
        return "LOW"

    return "INFO"


def calculate_threat(
    abuse_confidence=None,
    malicious_reports=None,
    threat_feed_confidence=None,
    config=None,
):
    """Calculate score and severity together."""
    score = calculate_risk_score(
        abuse_confidence=abuse_confidence,
        malicious_reports=malicious_reports,
        threat_feed_confidence=threat_feed_confidence,
        config=config,
    )

    return {
        "risk_score": score,
        "severity": classify_severity(score, config),
    }
