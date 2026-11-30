from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class DNSQuery:
    timestamp: datetime
    source_ip: str
    query: str
    query_type: str = "A"
    response_code: str = "NOERROR"
    response_size: int = 0
    ttl: int = 0
    raw: str = ""

    @property
    def normalized_domain(self) -> str:
        return self.query.strip().lower().rstrip(".")

    @property
    def is_nxdomain(self) -> bool:
        return self.response_code.upper() == "NXDOMAIN"


@dataclass
class DNSAlert:
    rule_name: str
    severity: str
    description: str
    source_ip: str
    domains: list[str] = field(default_factory=list)
    event_count: int = 0
    evidence: list[str] = field(default_factory=list)
    risk_score: int = 0
    timestamp: str = ""


@dataclass
class AnalysisResult:
    total_queries: int
    parsed_queries: int
    invalid_lines: int
    alerts: list[DNSAlert] = field(default_factory=list)
    queries: list[DNSQuery] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now().astimezone().isoformat()
    )
