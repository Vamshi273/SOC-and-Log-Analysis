import csv
from datetime import datetime, timezone
from pathlib import Path

from ip_threat_intelligence.ip_utils import validate_ip


PROJECT_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_COLUMNS = {
    "ip",
    "source",
    "observed_at",
    "event_type",
    "count",
    "notes",
}


def resolve_path(file_path):
    path = Path(file_path)

    if not path.is_absolute():
        path = PROJECT_ROOT / path

    return path


def validate_timestamp(value):
    try:
        timestamp = datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        return timestamp.isoformat()
    except (ValueError, AttributeError):
        raise ValueError("Invalid ISO 8601 timestamp")


def parse_dataset(file_path):
    path = resolve_path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    valid_records = []
    invalid_records = []

    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("CSV file is empty or has no header")

        missing_columns = REQUIRED_COLUMNS - set(reader.fieldnames)

        if missing_columns:
            raise ValueError(
                f"Missing required columns: {', '.join(sorted(missing_columns))}"
            )

        for row_number, row in enumerate(reader, start=2):
            try:
                ip_value = (row.get("ip") or "").strip()
                address = validate_ip(ip_value)

                if address is None:
                    raise ValueError("Invalid IPv4 or IPv6 address")

                source = (row.get("source") or "").strip()
                event_type = (row.get("event_type") or "").strip()
                notes = (row.get("notes") or "").strip()

                if not source:
                    raise ValueError("Source cannot be empty")

                if not event_type:
                    raise ValueError("Event type cannot be empty")

                count = int(row.get("count", ""))

                if count < 0:
                    raise ValueError("Count cannot be negative")

                observed_at = validate_timestamp(
                    row.get("observed_at", "")
                )

                valid_records.append({
                    "ip": str(address),
                    "source": source,
                    "observed_at": observed_at,
                    "event_type": event_type,
                    "count": count,
                    "notes": notes,
                    "ip_version": address.version,
                    "is_global": address.is_global,
                })

            except (ValueError, TypeError, AttributeError) as error:
                invalid_records.append({
                    "row_number": row_number,
                    "error": str(error),
                    "record": row,
                })

    return valid_records, invalid_records
