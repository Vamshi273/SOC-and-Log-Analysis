from datetime import datetime
from typing import Any

from .models import (
    Incident,
    IncidentCategory,
    IncidentStatus,
    Severity,
    Evidence,
    TimelineEntry,
    utc_now,
)


class IncidentManager:
    def __init__(self) -> None:
        self.incidents: dict[str, Incident] = {}

    def create_incident(self, incident: Incident) -> Incident:
        if not isinstance(incident, Incident):
            raise TypeError("incident must be an Incident instance")

        if incident.incident_id in self.incidents:
            raise ValueError("Incident ID already exists")

        self.incidents[incident.incident_id] = incident
        return incident

    def get_incident(self, incident_id: str) -> Incident:
        incident = self.incidents.get(incident_id)
        if incident is None:
            raise KeyError(f"Incident not found: {incident_id}")
        return incident

    def list_incidents(self) -> list[Incident]:
        return sorted(
            self.incidents.values(),
            key=lambda item: item.created_at,
            reverse=True,
        )

    def search_incidents(
        self,
        severity: Severity | str | None = None,
        status: IncidentStatus | str | None = None,
        category: IncidentCategory | str | None = None,
        assigned_to: str | None = None,
    ) -> list[Incident]:
        results = self.list_incidents()

        if severity is not None:
            severity = Severity(severity)
            results = [item for item in results if item.severity == severity]

        if status is not None:
            status = IncidentStatus(status)
            results = [item for item in results if item.status == status]

        if category is not None:
            category = IncidentCategory(category)
            results = [item for item in results if item.category == category]

        if assigned_to is not None:
            results = [
                item for item in results
                if item.assigned_to is not None
                and item.assigned_to.casefold() == assigned_to.casefold()
            ]

        return results

    def update_status(
        self,
        incident_id: str,
        status: IncidentStatus | str,
        performed_by: str,
        details: str | None = None,
    ) -> Incident:
        incident = self.get_incident(incident_id)
        new_status = IncidentStatus(status)

        if incident.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED):
            if new_status not in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED):
                raise ValueError("A resolved or closed incident cannot be reopened")

        old_status = incident.status
        incident.status = new_status
        incident.updated_at = utc_now()

        if new_status == IncidentStatus.RESOLVED:
            incident.resolved_at = incident.resolved_at or utc_now()

        incident.add_timeline_entry(
            TimelineEntry(
                action="STATUS_CHANGED",
                details=details or f"Status changed from {old_status.value} to {new_status.value}",
                performed_by=performed_by,
            )
        )

        return incident

    def assign_incident(
        self,
        incident_id: str,
        assigned_to: str,
        performed_by: str,
    ) -> Incident:
        if not assigned_to.strip():
            raise ValueError("assigned_to cannot be empty")

        incident = self.get_incident(incident_id)
        previous = incident.assigned_to
        incident.assigned_to = assigned_to.strip()
        incident.updated_at = utc_now()

        incident.add_timeline_entry(
            TimelineEntry(
                action="ASSIGNED",
                details=f"Assignment changed from {previous or 'Unassigned'} to {assigned_to.strip()}",
                performed_by=performed_by,
            )
        )

        return incident

    def add_evidence(
        self,
        incident_id: str,
        evidence: Evidence,
    ) -> Incident:
        incident = self.get_incident(incident_id)
        incident.add_evidence(evidence)

        incident.add_timeline_entry(
            TimelineEntry(
                action="EVIDENCE_ADDED",
                details=f"Evidence added: {evidence.name}",
                performed_by=evidence.collected_by,
            )
        )

        return incident

    def add_timeline_entry(
        self,
        incident_id: str,
        entry: TimelineEntry,
    ) -> Incident:
        incident = self.get_incident(incident_id)
        incident.add_timeline_entry(entry)
        return incident

    def record_remediation(
        self,
        incident_id: str,
        root_cause: str,
        remediation: str,
        performed_by: str,
    ) -> Incident:
        if not root_cause.strip() or not remediation.strip():
            raise ValueError("Root cause and remediation cannot be empty")

        incident = self.get_incident(incident_id)
        incident.root_cause = root_cause.strip()
        incident.remediation = remediation.strip()
        incident.updated_at = utc_now()

        incident.add_timeline_entry(
            TimelineEntry(
                action="REMEDIATION_RECORDED",
                details="Root cause and remediation details recorded",
                performed_by=performed_by,
            )
        )

        return incident

    def delete_incident(self, incident_id: str) -> None:
        incident = self.get_incident(incident_id)

        if incident.status != IncidentStatus.CLOSED:
            raise ValueError("Only closed incidents can be deleted")

        del self.incidents[incident_id]

    def statistics(self) -> dict[str, Any]:
        incidents = list(self.incidents.values())

        return {
            "total": len(incidents),
            "by_severity": {
                severity.value: sum(
                    item.severity == severity for item in incidents
                )
                for severity in Severity
            },
            "by_status": {
                status.value: sum(
                    item.status == status for item in incidents
                )
                for status in IncidentStatus
            },
            "by_category": {
                category.value: sum(
                    item.category == category for item in incidents
                )
                for category in IncidentCategory
            },
            "unassigned": sum(
                item.assigned_to is None for item in incidents
            ),
        }

    def export_data(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.list_incidents()]

    def import_data(self, records: list[dict[str, Any]]) -> int:
        imported = 0

        for record in records:
            incident = Incident.from_dict(record)

            if incident.incident_id in self.incidents:
                raise ValueError(
                    f"Duplicate incident ID: {incident.incident_id}"
                )

            self.incidents[incident.incident_id] = incident
            imported += 1

        return imported
