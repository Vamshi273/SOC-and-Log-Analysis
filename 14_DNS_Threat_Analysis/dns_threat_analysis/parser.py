import ipaddress
from datetime import datetime

from .models import DNSQuery


def parse_dns_line(line: str) -> DNSQuery:
    parts = [part.strip() for part in line.strip().split("|")]

    if len(parts) != 7:
        raise ValueError("Expected exactly 7 pipe-separated fields")

    timestamp_text, source_ip, domain, query_type, response_code, response_size, ttl = parts

    timestamp = datetime.fromisoformat(timestamp_text)

    ipaddress.ip_address(source_ip)

    if not domain or "." not in domain:
        raise ValueError("Invalid or missing DNS domain")

    if not query_type or not response_code:
        raise ValueError("Missing query type or response code")

    response_size_value = int(response_size)
    ttl_value = int(ttl)

    if response_size_value < 0 or ttl_value < 0:
        raise ValueError("Response size and TTL cannot be negative")

    return DNSQuery(
        timestamp=timestamp,
        source_ip=source_ip,
        query=domain,
        query_type=query_type.upper(),
        response_code=response_code.upper(),
        response_size=response_size_value,
        ttl=ttl_value,
        raw=line.strip(),
    )


def parse_dns_logs(file_path: str) -> tuple[list[DNSQuery], int]:
    queries = []
    invalid_lines = 0

    with open(file_path, "r", encoding="utf-8-sig") as log_file:
        for line in log_file:
            stripped = line.strip()

            if not stripped or stripped.startswith("#"):
                continue

            try:
                queries.append(parse_dns_line(stripped))
            except (ValueError, TypeError, OverflowError):
                invalid_lines += 1

    return queries, invalid_lines
