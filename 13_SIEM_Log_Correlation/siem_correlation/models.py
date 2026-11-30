from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
import uuid


class EventType(str, Enum):
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    PROCESS_EXECUTION = "PROCESS_EXECUTION"
    NETWORK_CONNECTION = "NETWORK_CONNECTION"
    DNS_QUERY = "DNS_QUERY"
    FILE_ACCESS = "FILE_ACCESS"
    OTHER = "OTHER"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def parse_timestamp(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str):
        try:
            result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"Invalid timestamp: {value}") from exc
    else:
        raise TypeError("Timestamp must be a string or datetime")

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result.astimezone(timezone.utc)


@dataclass
class SecurityEvent:
    timestamp: datetime | str
    source: str
    event_type: EventType | str
    username: str = ""
    source_ip: str = ""
    hostname: str = ""
    destination_ip: str = ""
    process_name: str = ""
    description: str = ""
    raw_data: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def __post_init__(self) -> None:
        self.timestamp = parse_timestamp(self.timestamp)

        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("Event source cannot be empty")

        self.source = self.source.strip()

        if isinstance(self.event_type, str):
            try:
                self.event_type = EventType(self.event_type.upper())
            except ValueError as exc:
                raise ValueError(
                    f"Unsupported event type: {self.event_type}"
                ) from exc

        if not isinstance(self.event_type, EventType):
            raise TypeError("event_type must be an EventType or string")

        for name in (
            "username",
            "source_ip",
            "hostname",
            "destination_ip",
            "process_name",
            "description",
        ):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise TypeError(f"{name} must be a string")
            setattr(self, name, value.strip())

        if not isinstance(self.raw_data, dict):
            raise TypeError("raw_data must be a dictionary")

        if not isinstance(self.event_id, str) or not self.event_id.strip():
            raise ValueError("event_id cannot be empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "source": self.source,
            "event_type": self.event_type.value,
            "username": self.username,
            "source_ip": self.source_ip,
            "hostname": self.hostname,
            "destination_ip": self.destination_ip,
            "process_name": self.process_name,
            "description": self.description,
            "raw_data": self.raw_data,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityEvent":
        return cls(**data)


@dataclass
class CorrelatedIncident:
    title: str
    description: str
    events: list[SecurityEvent]
    severity: Severity
    risk_score: int
    rule_name: str
    entities: dict[str, list[str]] = field(default_factory=dict)
    incident_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    def __post_init__(self) -> None:
        if not self.title.strip():
            raise ValueError("Incident title cannot be empty")

        if not 0 <= self.risk_score <= 100:
            raise ValueError("Risk score must be between 0 and 100")

        if not isinstance(self.severity, Severity):
            self.severity = Severity(self.severity)

        if not self.events:
            raise ValueError("A correlated incident must contain events")

        self.created_at = parse_timestamp(self.created_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "risk_score": self.risk_score,
            "rule_name": self.rule_name,
            "created_at": self.created_at.isoformat(),
            "entities": self.entities,
            "events": [event.to_dict() for event in self.events],
        }
