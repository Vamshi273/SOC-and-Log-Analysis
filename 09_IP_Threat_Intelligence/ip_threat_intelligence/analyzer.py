from collections import defaultdict
from pathlib import Path

from ip_threat_intelligence.parser import parse_dataset
from ip_threat_intelligence.threat_feed import (
    load_threat_feed,
    get_ip_reputation,
)
from ip_threat_intelligence.scoring import (
    load_scoring_config,
    calculate_threat,
)


def analyze_dataset(
    dataset_path="datasets/sample_ip_events.csv",
    feed_path="config/threat_feed.json",
    config_path="config/detection_rules.json",
):
    """Analyze IP events using local threat intelligence."""

    records, invalid_records = parse_dataset(dataset_path)

    indicators = load_threat_feed(feed_path)
    config = load_scoring_config(config_path)

    grouped = defaultdict(list)

    for record in records:
        grouped[record["ip"]].append(record)

    results = []

    for ip, events in sorted(grouped.items()):
        reputation = get_ip_reputation(ip, indicators)

        total_events = sum(event["count"] for event in events)

        threat = calculate_threat(
            threat_feed_confidence=(
                reputation["confidence"]
                if reputation["is_listed"]
                else None
            ),
            config=config,
        )

        results.append({
            "ip": ip,
            "ip_version": events[0]["ip_version"],
            "is_global": events[0]["is_global"],
            "total_observations": len(events),
            "total_event_count": total_events,
            "sources": sorted({
                event["source"] for event in events
            }),
            "event_types": sorted({
                event["event_type"] for event in events
            }),
            "first_seen": min(
                event["observed_at"] for event in events
            ),
            "last_seen": max(
                event["observed_at"] for event in events
            ),
            "is_listed": reputation["is_listed"],
            "threat_confidence": reputation["confidence"],
            "threat_categories": reputation["categories"],
            "threat_matches": reputation["matches"],
            "risk_score": threat["risk_score"],
            "severity": threat["severity"],
        })

    summary = {
        "total_records": len(records),
        "invalid_records": len(invalid_records),
        "unique_ips": len(results),
        "listed_ips": sum(
            result["is_listed"] for result in results
        ),
        "unlisted_ips": sum(
            not result["is_listed"] for result in results
        ),
        "severity_counts": {
            severity: sum(
                result["severity"] == severity
                for result in results
            )
            for severity in (
                "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"
            )
        },
    }

    return {
        "summary": summary,
        "results": results,
        "invalid_records": invalid_records,
    }
