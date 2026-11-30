import math
import re
from collections import Counter, defaultdict
from datetime import timedelta

from .models import DNSAlert, DNSQuery


SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "work", "gq", "tk",
    "ml", "cf", "ga", "zip", "mov"
}


def calculate_entropy(value: str) -> float:
    if not value:
        return 0.0

    counts = Counter(value.lower())
    length = len(value)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def detect_suspicious_tlds(queries: list[DNSQuery]) -> list[DNSAlert]:
    alerts = []
    seen = set()

    for query in queries:
        domain = query.normalized_domain
        tld = domain.rsplit(".", 1)[-1]

        if tld in SUSPICIOUS_TLDS:
            key = (query.source_ip, domain)

            if key in seen:
                continue

            seen.add(key)
            alerts.append(DNSAlert(
                rule_name="Suspicious TLD",
                severity="MEDIUM",
                description=f"DNS query used a potentially risky TLD: .{tld}",
                source_ip=query.source_ip,
                domains=[domain],
                event_count=1,
                evidence=[query.raw],
            ))

    return alerts


def detect_dga_domains(queries: list[DNSQuery]) -> list[DNSAlert]:
    alerts = []
    seen = set()

    for query in queries:
        domain = query.normalized_domain
        labels = domain.split(".")

        if len(labels) < 2:
            continue

        label = max(labels[:-1], key=len)
        entropy = calculate_entropy(label)

        digit_ratio = sum(char.isdigit() for char in label) / max(len(label), 1)
        consonant_ratio = sum(
            char in "bcdfghjklmnpqrstvwxyz" for char in label
        ) / max(len(label), 1)

        suspicious = (
            len(label) >= 18
            and entropy >= 3.5
            and (digit_ratio >= 0.15 or consonant_ratio >= 0.75)
        )

        key = (query.source_ip, domain)

        if suspicious and key not in seen:
            seen.add(key)
            alerts.append(DNSAlert(
                rule_name="DGA-like Domain",
                severity="HIGH",
                description="Domain contains a long, high-entropy label that may be algorithmically generated.",
                source_ip=query.source_ip,
                domains=[domain],
                event_count=1,
                evidence=[
                    f"Label: {label}",
                    f"Entropy: {entropy:.2f}",
                    query.raw,
                ],
            ))

    return alerts


def detect_dns_tunneling(queries: list[DNSQuery]) -> list[DNSAlert]:
    alerts = []
    grouped = defaultdict(list)

    for query in queries:
        grouped[query.source_ip].append(query)

    for source_ip, events in grouped.items():
        suspicious = []

        for query in events:
            domain = query.normalized_domain
            longest_label = max(domain.split("."), key=len)
            entropy = calculate_entropy(longest_label)

            if len(domain) >= 55 or (
                len(longest_label) >= 30 and entropy >= 3.5
            ):
                suspicious.append(query)

        if len(suspicious) >= 3:
            alerts.append(DNSAlert(
                rule_name="Possible DNS Tunneling",
                severity="CRITICAL",
                description="Multiple unusually long or high-entropy DNS queries detected from one source.",
                source_ip=source_ip,
                domains=sorted({
                    event.normalized_domain for event in suspicious
                }),
                event_count=len(suspicious),
                evidence=[
                    f"{event.normalized_domain} ({len(event.normalized_domain)} characters)"
                    for event in suspicious[:10]
                ],
            ))

    return alerts


def detect_high_volume_queries(queries: list[DNSQuery]) -> list[DNSAlert]:
    alerts = []
    grouped = defaultdict(list)

    for query in queries:
        grouped[query.source_ip].append(query)

    for source_ip, events in grouped.items():
        events.sort(key=lambda event: event.timestamp)

        left = 0
        max_count = 0
        best_left = 0
        best_right = 0

        for right, current in enumerate(events):
            while (
                current.timestamp - events[left].timestamp
                > timedelta(minutes=5)
            ):
                left += 1

            count = right - left + 1

            if count > max_count:
                max_count = count
                best_left = left
                best_right = right

        if max_count >= 50:
            window_events = events[best_left:best_right + 1]

            alerts.append(DNSAlert(
                rule_name="High-Volume DNS Queries",
                severity="HIGH",
                description="At least 50 DNS queries were observed from one source within five minutes.",
                source_ip=source_ip,
                domains=sorted({
                    event.normalized_domain
                    for event in window_events
                }),
                event_count=max_count,
                evidence=[
                    f"Window: {window_events[0].timestamp.isoformat()} to {window_events[-1].timestamp.isoformat()}",
                    f"Query count: {max_count}",
                ],
            ))

    return alerts

def detect_nxdomain_spikes(queries: list[DNSQuery]) -> list[DNSAlert]:
    alerts = []
    grouped = defaultdict(list)

    for query in queries:
        if query.is_nxdomain:
            grouped[query.source_ip].append(query)

    for source_ip, events in grouped.items():
        if len(events) >= 10:
            alerts.append(DNSAlert(
                rule_name="NXDOMAIN Spike",
                severity="HIGH",
                description="Repeated requests for nonexistent domains may indicate DGA activity or DNS misconfiguration.",
                source_ip=source_ip,
                domains=sorted({
                    event.normalized_domain for event in events
                }),
                event_count=len(events),
                evidence=[
                    f"NXDOMAIN responses: {len(events)}",
                    f"Unique domains: {len({event.normalized_domain for event in events})}",
                ],
            ))

    return alerts


def detect_all(queries: list[DNSQuery]) -> list[DNSAlert]:
    alerts = []

    detectors = [
        detect_suspicious_tlds,
        detect_dga_domains,
        detect_dns_tunneling,
        detect_high_volume_queries,
        detect_nxdomain_spikes,
    ]

    for detector in detectors:
        alerts.extend(detector(queries))

    return alerts
