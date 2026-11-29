import ipaddress
import re
from urllib.parse import urlsplit


HASH_PATTERNS = {
    "MD5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "SHA1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "SHA256": re.compile(r"^[a-fA-F0-9]{64}$"),
}


def validate_ip(value):
    try:
        ipaddress.ip_address(value.strip())
        return True
    except (ValueError, AttributeError):
        return False


def classify_ip(value):
    """Classify IP addresses, including documentation and special ranges."""
    try:
        address = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        return "INVALID"

    if address.is_loopback:
        return "LOOPBACK"

    if address.is_global:
        return "PUBLIC"

    documentation_ranges = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    ]

    if any(address in network for network in documentation_ranges):
        return "RESERVED"

    if (
        address.is_reserved
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
    ):
        return "RESERVED"

    if address.is_private:
        return "PRIVATE"

    return "RESERVED"


def validate_domain(value):
    if not isinstance(value, str):
        return False

    domain = value.strip().rstrip(".")

    if not domain or len(domain) > 253:
        return False

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    labels = domain.split(".")
    pattern = re.compile(r"^(?!-)[a-zA-Z0-9-]{1,63}(?<!-)$")

    if len(labels) < 2:
        return False

    if not all(pattern.fullmatch(label) for label in labels):
        return False

    return bool(re.fullmatch(r"[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]+", labels[-1]))


def validate_url(value):
    if not isinstance(value, str):
        return False

    try:
        parsed = urlsplit(value.strip())

        if parsed.scheme.lower() not in ("http", "https"):
            return False

        if not parsed.hostname or parsed.username or parsed.password:
            return False

        try:
            parsed.port
        except ValueError:
            return False

        if validate_ip(parsed.hostname):
            return True

        return validate_domain(parsed.hostname)

    except (ValueError, AttributeError):
        return False


def validate_email(value):
    if not isinstance(value, str) or len(value) > 254:
        return False

    value = value.strip()

    if value.count("@") != 1:
        return False

    local, domain = value.rsplit("@", 1)

    if not local or len(local) > 64:
        return False

    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False

    if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", local):
        return False

    return validate_domain(domain)


def identify_hash(value):
    if not isinstance(value, str):
        return None

    value = value.strip()

    for algorithm, pattern in HASH_PATTERNS.items():
        if pattern.fullmatch(value):
            return algorithm

    return None


def validate_hash(value):
    return identify_hash(value) is not None
