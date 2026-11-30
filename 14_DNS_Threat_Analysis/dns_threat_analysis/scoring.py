from .models import DNSAlert


SEVERITY_WEIGHTS = {
    "LOW": 10,
    "MEDIUM": 25,
    "HIGH": 40,
    "CRITICAL": 55,
}

RULE_WEIGHTS = {
    "Suspicious TLD": 10,
    "DGA-like Domain": 20,
    "Possible DNS Tunneling": 25,
    "High-Volume DNS Queries": 15,
    "NXDOMAIN Spike": 15,
}


def calculate_risk_score(alert: DNSAlert) -> int:
    score = SEVERITY_WEIGHTS.get(alert.severity.upper(), 0)

    score += RULE_WEIGHTS.get(alert.rule_name, 0)

    if alert.event_count >= 50:
        score += 15
    elif alert.event_count >= 10:
        score += 10
    elif alert.event_count >= 3:
        score += 5

    unique_domains = len(set(alert.domains))

    if unique_domains >= 20:
        score += 10
    elif unique_domains >= 5:
        score += 5

    return min(score, 100)


def classify_severity(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def score_alerts(alerts: list[DNSAlert]) -> list[DNSAlert]:
    for alert in alerts:
        alert.risk_score = calculate_risk_score(alert)
        alert.severity = classify_severity(alert.risk_score)

    return alerts
