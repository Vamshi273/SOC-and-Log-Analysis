import re
from urllib.parse import urlsplit

from .validators import (
    validate_ip,
    validate_domain,
    validate_url,
    validate_email,
    identify_hash,
)


PATTERNS = {
    "URL": re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE),
    "EMAIL": re.compile(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    ),
    "HASH": re.compile(
        r"(?i)\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b"
    ),
    "IPV4": re.compile(
        r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
    ),
    "IPV6": re.compile(
        r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])"
    ),
    "DOMAIN": re.compile(
        r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b"
    ),
}


def clean_indicator(value):
    return value.rstrip(".,;:!?)]}>'\"")


def extract_iocs(text):
    """Extract and deduplicate indicators from untrusted text."""
    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    results = {
        "ipv4": [],
        "ipv6": [],
        "domains": [],
        "urls": [],
        "emails": [],
        "hashes": [],
    }

    seen = {category: set() for category in results}

    def add(category, value):
        if category == "hashes":
            key = value["value"].lower()
        else:
            key = value.lower()

        if key not in seen[category]:
            seen[category].add(key)
            results[category].append(value)

    url_hosts = set()
    url_spans = []

    for match in PATTERNS["URL"].finditer(text):
        value = clean_indicator(match.group())

        if validate_url(value):
            add("urls", value)
            url_hosts.add(urlsplit(value).hostname.lower())
            url_spans.append(match.span())

    for match in PATTERNS["EMAIL"].finditer(text):
        value = match.group()

        if validate_email(value):
            add("emails", value)

    for match in PATTERNS["HASH"].finditer(text):
        value = match.group()
        algorithm = identify_hash(value)

        if algorithm:
            add("hashes", {
                "value": value,
                "type": algorithm,
            })

    for match in PATTERNS["IPV4"].finditer(text):
        value = match.group()

        if validate_ip(value):
            add("ipv4", value)

    for match in PATTERNS["IPV6"].finditer(text):
        value = match.group()

        if validate_ip(value):
            add("ipv6", value)

    for match in PATTERNS["DOMAIN"].finditer(text):
        value = match.group().lower()

        if any(start <= match.start() < end for start, end in url_spans):
            continue

        if value in url_hosts:
            continue

        if validate_domain(value):
            add("domains", value)

    return results
