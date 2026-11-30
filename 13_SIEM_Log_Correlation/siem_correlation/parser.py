import csv
import json
from pathlib import Path
from typing import Any

from .models import SecurityEvent


class EventParser:
    def __init__(self) -> None:
        self.errors: list[dict[str, Any]] = []

    def parse_record(self, record: dict[str, Any], source: str) -> SecurityEvent:
        data = dict(record)
        data.setdefault("source", source)

        return SecurityEvent.from_dict(data)

    def parse_json(self, file_path: str | Path) -> list[SecurityEvent]:
        path = Path(file_path)
        events = []

        try:
            with path.open("r", encoding="utf-8-sig") as file:
                content = json.load(file)

            if isinstance(content, dict):
                content = content.get("events", [content])

            if not isinstance(content, list):
                raise ValueError("JSON must contain an event list")

            for index, record in enumerate(content, start=1):
                try:
                    if not isinstance(record, dict):
                        raise ValueError("Event record must be an object")

                    events.append(self.parse_record(record, path.name))
                except (ValueError, TypeError, KeyError) as exc:
                    self.errors.append({
                        "file": str(path),
                        "record": index,
                        "error": str(exc),
                    })

        except (OSError, json.JSONDecodeError, ValueError) as exc:
            self.errors.append({
                "file": str(path),
                "record": None,
                "error": str(exc),
            })

        return events

    def parse_csv(self, file_path: str | Path) -> list[SecurityEvent]:
        path = Path(file_path)
        events = []

        try:
            with path.open(
                "r", encoding="utf-8-sig", newline=""
            ) as file:
                reader = csv.DictReader(file)

                if not reader.fieldnames:
                    raise ValueError("CSV file has no header")

                for index, record in enumerate(reader, start=2):
                    try:
                        events.append(self.parse_record(record, path.name))
                    except (ValueError, TypeError, KeyError) as exc:
                        self.errors.append({
                            "file": str(path),
                            "record": index,
                            "error": str(exc),
                        })

        except (OSError, csv.Error, ValueError) as exc:
            self.errors.append({
                "file": str(path),
                "record": None,
                "error": str(exc),
            })

        return events

    def parse_file(self, file_path: str | Path) -> list[SecurityEvent]:
        path = Path(file_path)

        if not path.is_file():
            self.errors.append({
                "file": str(path),
                "record": None,
                "error": "File does not exist",
            })
            return []

        suffix = path.suffix.lower()

        if suffix == ".json":
            return self.parse_json(path)

        if suffix == ".csv":
            return self.parse_csv(path)

        self.errors.append({
            "file": str(path),
            "record": None,
            "error": f"Unsupported file format: {suffix}",
        })
        return []

    def parse_files(
        self, file_paths: list[str | Path]
    ) -> list[SecurityEvent]:
        events = []
        seen_ids = set()

        for file_path in file_paths:
            for event in self.parse_file(file_path):
                if event.event_id in seen_ids:
                    self.errors.append({
                        "file": str(file_path),
                        "record": event.event_id,
                        "error": "Duplicate event ID",
                    })
                    continue

                seen_ids.add(event.event_id)
                events.append(event)

        return sorted(events, key=lambda event: event.timestamp)
