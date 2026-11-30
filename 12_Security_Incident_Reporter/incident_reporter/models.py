from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
import uuid


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IncidentStatus(str, Enum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class IncidentCategory(str, Enum):
    MALWARE = "MALWARE"
    PHISHING = "PHISHING"
    BRUTE_FORCE = "BRUTE_FORCE"
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    NETWORK_INTRUSION = "NETWORK_INTRUSION"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    OTHER = "OTHER"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_datetime(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        result = value
    else:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result


@dataclass
class Evidence:
    name: str
    description: str
    source: str
    collected_by: str
    collected_at: datetime = field(default_factory=utc_now)
    evidence_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    file_path: str | None = None
    sha256: str | None = None

    def __post_init__(self) -> None:
        for field_name in ("name", "description", "source", "collected_by"):
            if not getattr(self, field_name).strip():
                raise ValueError(f"{field_name} cannot be empty")

        self.collected_at = parse_datetime(self.collected_at)

        if self.sha256 is not None:
            import re
            if not re.fullmatch(r"[a-fA-F0-9]{64}", self.sha256):
                raise ValueError("sha256 must contain exactly 64 hexadecimal characters")

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "name": self.name,
            "description": self.description,
            "source": self.source,
            "collected_by": self.collected_by,
            "collected_at": self.collected_at.isoformat(),
            "file_path": self.file_path,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Evidence":
        values = dict(data)
        values["collected_at"] = parse_datetime(values["collected_at"])
        return cls(**values)


@dataclass
class TimelineEntry:
    action: str
    details: str
    performed_by: str
    timestamp: datetime = field(default_factory=utc_now)
    entry_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def __post_init__(self) -> None:
        for field_name in ("action", "details", "performed_by"):
            if not getattr(self, field_name).strip():
                raise ValueError(f"{field_name} cannot be empty")

        self.timestamp = parse_datetime(self.timestamp)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "action": self.action,
            "details": self.details,
            "performed_by": self.performed_by,
            "timestamp": self.timestamp.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TimelineEntry":
        values = dict(data)
        values["timestamp"] = parse_datetime(values["timestamp"])
        return cls(**values)


@dataclass
class Incident:
    title: str
    description: str
    category: IncidentCategory
    severity: Severity
    reported_by: str
    affected_assets: list[str] = field(default_factory=list)
    status: IncidentStatus = IncidentStatus.OPEN
    assigned_to: str | None = None
    incident_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)
    resolved_at: datetime | None = None
    evidence: list[Evidence] = field(default_factory=list)
    timeline: list[TimelineEntry] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    root_cause: str | None = None
    remediation: str | None = None

    def __post_init__(self) -> None:
        for field_name in ("title", "description", "reported_by"):
            if not getattr(self, field_name).strip():
                raise ValueError(f"{field_name} cannot be empty")

        self.category = IncidentCategory(self.category)
        self.severity = Severity(self.severity)
        self.status = IncidentStatus(self.status)
        self.created_at = parse_datetime(self.created_at)
        self.updated_at = parse_datetime(self.updated_at)

        if self.resolved_at is not None:
            self.resolved_at = parse_datetime(self.resolved_at)

        if self.updated_at < self.created_at:
            raise ValueError("updated_at cannot be earlier than created_at")

        if self.resolved_at and self.resolved_at < self.created_at:
            raise ValueError("resolved_at cannot be earlier than created_at")

        if any(not asset.strip() for asset in self.affected_assets):
            raise ValueError("affected_assets cannot contain empty values")

    def add_evidence(self, evidence: Evidence) -> None:
        if not isinstance(evidence, Evidence):
            raise TypeError("evidence must be an Evidence instance")
        self.evidence.append(evidence)
        self.updated_at = utc_now()

    def add_timeline_entry(self, entry: TimelineEntry) -> None:
        if not isinstance(entry, TimelineEntry):
            raise TypeError("entry must be a TimelineEntry instance")
        self.timeline.append(entry)
        self.updated_at = utc_now()

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "description": self.description,
            "category": self.category.value,
            "severity": self.severity.value,
            "status": self.status.value,
            "reported_by": self.reported_by,
            "assigned_to": self.assigned_to,
            "affected_assets": self.affected_assets,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "resolved_at": (
                self.resolved_at.isoformat() if self.resolved_at else None
            ),
            "evidence": [item.to_dict() for item in self.evidence],
            "timeline": [item.to_dict() for item in self.timeline],
            "tags": self.tags,
            "root_cause": self.root_cause,
            "remediation": self.remediation,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Incident":
        values = dict(data)

        values["created_at"] = parse_datetime(values["created_at"])
        values["updated_at"] = parse_datetime(values["updated_at"])

        if values.get("resolved_at"):
            values["resolved_at"] = parse_datetime(values["resolved_at"])

        values["evidence"] = [
            Evidence.from_dict(item) for item in values.get("evidence", [])
        ]
        values["timeline"] = [
            TimelineEntry.from_dict(item) for item in values.get("timeline", [])
        ]

        return cls(**values)
