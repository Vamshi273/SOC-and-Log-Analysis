import pytest

from incident_reporter.models import (
    Incident,
    IncidentCategory,
    IncidentStatus,
    Severity,
    Evidence,
    TimelineEntry,
)
from incident_reporter.manager import IncidentManager


@pytest.fixture
def manager():
    instance = IncidentManager()
    instance.create_incident(
        Incident(
            title="SSH Brute Force",
            description="Repeated failed SSH login attempts.",
            category=IncidentCategory.BRUTE_FORCE,
            severity=Severity.HIGH,
            reported_by="SOC Analyst",
            affected_assets=["Linux Server"],
        )
    )
    return instance


def test_create_and_retrieve_incident(manager):
    incident = manager.list_incidents()[0]
    assert manager.get_incident(incident.incident_id) is incident


def test_duplicate_incident_rejected(manager):
    incident = manager.list_incidents()[0]
    with pytest.raises(ValueError):
        manager.create_incident(incident)


def test_missing_incident_rejected(manager):
    with pytest.raises(KeyError):
        manager.get_incident("missing-id")


def test_search_by_severity(manager):
    results = manager.search_incidents(severity=Severity.HIGH)
    assert len(results) == 1


def test_search_by_status(manager):
    results = manager.search_incidents(status=IncidentStatus.OPEN)
    assert len(results) == 1


def test_search_by_category(manager):
    results = manager.search_incidents(category=IncidentCategory.BRUTE_FORCE)
    assert len(results) == 1


def test_update_status(manager):
    incident = manager.list_incidents()[0]
    manager.update_status(
        incident.incident_id,
        IncidentStatus.INVESTIGATING,
        "Analyst",
    )
    assert incident.status == IncidentStatus.INVESTIGATING
    assert incident.timeline[-1].action == "STATUS_CHANGED"


def test_assign_incident(manager):
    incident = manager.list_incidents()[0]
    manager.assign_incident(incident.incident_id, "Analyst A", "Manager")
    assert incident.assigned_to == "Analyst A"


def test_add_evidence(manager):
    incident = manager.list_incidents()[0]
    evidence = Evidence(
        name="Authentication log",
        description="Sample SSH authentication records.",
        source="Linux auth log",
        collected_by="Analyst",
    )
    manager.add_evidence(incident.incident_id, evidence)
    assert len(incident.evidence) == 1
    assert incident.timeline[-1].action == "EVIDENCE_ADDED"


def test_add_timeline_entry(manager):
    incident = manager.list_incidents()[0]
    entry = TimelineEntry(
        action="INVESTIGATION_STARTED",
        details="Analyst started investigation.",
        performed_by="Analyst",
    )
    manager.add_timeline_entry(incident.incident_id, entry)
    assert incident.timeline[-1].action == "INVESTIGATION_STARTED"


def test_record_remediation(manager):
    incident = manager.list_incidents()[0]
    manager.record_remediation(
        incident.incident_id,
        "Compromised credentials.",
        "Reset credentials and restricted SSH access.",
        "Analyst",
    )
    assert incident.root_cause == "Compromised credentials."


def test_statistics(manager):
    stats = manager.statistics()
    assert stats["total"] == 1
    assert stats["by_severity"]["HIGH"] == 1
    assert stats["unassigned"] == 1


def test_export_and_import(manager):
    records = manager.export_data()
    restored = IncidentManager()
    assert restored.import_data(records) == 1
    assert restored.list_incidents()[0].title == "SSH Brute Force"


def test_only_closed_incidents_can_be_deleted(manager):
    incident = manager.list_incidents()[0]
    with pytest.raises(ValueError):
        manager.delete_incident(incident.incident_id)

    manager.update_status(incident.incident_id, IncidentStatus.CLOSED, "Analyst")
    manager.delete_incident(incident.incident_id)
    assert manager.statistics()["total"] == 0


def test_resolved_incident_cannot_be_reopened(manager):
    incident = manager.list_incidents()[0]
    manager.update_status(incident.incident_id, IncidentStatus.RESOLVED, "Analyst")

    with pytest.raises(ValueError):
        manager.update_status(incident.incident_id, IncidentStatus.OPEN, "Analyst")


def test_empty_title_rejected():
    with pytest.raises(ValueError):
        Incident(
            title="",
            description="Test description",
            category=IncidentCategory.OTHER,
            severity=Severity.LOW,
            reported_by="Analyst",
        )


def test_invalid_evidence_hash_rejected():
    with pytest.raises(ValueError):
        Evidence(
            name="Evidence",
            description="Test",
            source="Test source",
            collected_by="Analyst",
            sha256="invalid",
        )
