import ipaddress


def validate_ip(value):
    """Validate an IPv4 or IPv6 address."""
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def classify_ip(value):
    """Return basic classification details for an IP address."""
    address = validate_ip(value)

    if address is None:
        return {
            "valid": False,
            "version": None,
            "is_private": False,
            "is_global": False,
            "is_reserved": False,
            "is_loopback": False,
        }

    return {
        "valid": True,
        "version": address.version,
        "is_private": address.is_private,
        "is_global": address.is_global,
        "is_reserved": address.is_reserved,
        "is_loopback": address.is_loopback,
    }
