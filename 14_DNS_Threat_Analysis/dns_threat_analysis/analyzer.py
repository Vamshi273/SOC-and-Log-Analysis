from collections import Counter

from .models import AnalysisResult
from .parser import parse_dns_logs
from .rules import detect_all
from .scoring import score_alerts


def analyze_dns_logs(file_path: str) -> AnalysisResult:
    queries, invalid_lines = parse_dns_logs(file_path)

    alerts = detect_all(queries)
    alerts = score_alerts(alerts)

    severity_counts = Counter(
        alert.severity for alert in alerts
    )

    rule_counts = Counter(
        alert.rule_name for alert in alerts
    )

    source_counts = Counter(
        query.source_ip for query in queries
    )

    summary = {
        "total_alerts": len(alerts),
        "severity_distribution": dict(severity_counts),
        "rule_distribution": dict(rule_counts),
        "top_source_ips": dict(source_counts.most_common(10)),
        "unique_source_ips": len(source_counts),
        "unique_domains": len({
            query.normalized_domain for query in queries
        }),
        "nxdomain_queries": sum(
            query.is_nxdomain for query in queries
        ),
    }

    return AnalysisResult(
        total_queries=len(queries) + invalid_lines,
        parsed_queries=len(queries),
        invalid_lines=invalid_lines,
        alerts=alerts,
        queries=queries,
        summary=summary,
    )
