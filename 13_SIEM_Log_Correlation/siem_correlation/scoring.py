from .models import Severity


RULE_BASE_SCORES = {
    "BRUTE_FORCE": 65,
    "SUCCESS_AFTER_FAILURES": 85,
    "PRIVILEGE_ESCALATION": 90,
    "SUSPICIOUS_PROCESS": 75,
}


def calculate_risk_score(rule_name: str, event_count: int) -> int:
    if event_count < 1:
        raise ValueError("Event count must be positive")

    base_score = RULE_BASE_SCORES.get(rule_name, 30)
    event_bonus = min((event_count - 1) * 3, 15)

    return min(base_score + event_bonus, 100)


def classify_severity(score: int) -> Severity:
    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100")

    if score >= 90:
        return Severity.CRITICAL
    if score >= 70:
        return Severity.HIGH
    if score >= 40:
        return Severity.MEDIUM

    return Severity.LOW
