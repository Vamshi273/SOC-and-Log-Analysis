from .models import CorrelatedIncident, SecurityEvent
from .rules import CorrelationRules
from .scoring import calculate_risk_score, classify_severity


class SIEMCorrelator:
    def __init__(
        self,
        rules: CorrelationRules | None = None,
    ) -> None:
        self.rules = rules or CorrelationRules()

    def correlate(
        self, events: list[SecurityEvent]
    ) -> list[CorrelatedIncident]:
        detections = self.rules.detect_all(events)
        incidents = []

        for detection in detections:
            related_events = detection["events"]

            score = calculate_risk_score(
                detection["rule_name"],
                len(related_events),
            )

            incident = CorrelatedIncident(
                title=detection["title"],
                description=detection["description"],
                events=related_events,
                severity=classify_severity(score),
                risk_score=score,
                rule_name=detection["rule_name"],
                entities=detection.get("entities", {}),
            )

            incidents.append(incident)

        return sorted(
            incidents,
            key=lambda incident: (
                incident.risk_score,
                incident.created_at,
            ),
            reverse=True,
        )
