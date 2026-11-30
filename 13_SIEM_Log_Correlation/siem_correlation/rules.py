from collections import defaultdict
from datetime import timedelta

from .models import EventType, SecurityEvent


class CorrelationRules:
    def __init__(
        self,
        brute_force_threshold: int = 5,
        correlation_window_minutes: int = 10,
    ) -> None:
        if brute_force_threshold < 2:
            raise ValueError("Brute-force threshold must be at least 2")

        if correlation_window_minutes < 1:
            raise ValueError("Correlation window must be positive")

        self.brute_force_threshold = brute_force_threshold
        self.window = timedelta(minutes=correlation_window_minutes)

    def _within_window(
        self,
        first: SecurityEvent,
        second: SecurityEvent,
    ) -> bool:
        return (
            timedelta(0)
            <= second.timestamp - first.timestamp
            <= self.window
        )

    def detect_brute_force(
        self, events: list[SecurityEvent]
    ) -> list[dict]:
        grouped = defaultdict(list)

        for event in events:
            if (
                event.event_type == EventType.LOGIN_FAILURE
                and event.source_ip
            ):
                grouped[event.source_ip].append(event)

        alerts = []

        for ip_address, failures in grouped.items():
            failures.sort(key=lambda event: event.timestamp)

            for start in range(len(failures)):
                window_events = [
                    event for event in failures[start:]
                    if self._within_window(
                        failures[start], event
                    )
                ]

                if len(window_events) >= self.brute_force_threshold:
                    alerts.append({
                        "rule_name": "BRUTE_FORCE",
                        "title": "Possible Brute-Force Attack",
                        "description": (
                            f"{len(window_events)} failed login attempts "
                            f"from {ip_address} within the configured window."
                        ),
                        "events": window_events,
                        "entities": {"source_ip": [ip_address]},
                    })
                    break

        return alerts

    def detect_success_after_failures(
        self, events: list[SecurityEvent]
    ) -> list[dict]:
        failures_by_ip = defaultdict(list)

        for event in events:
            if (
                event.event_type == EventType.LOGIN_FAILURE
                and event.source_ip
            ):
                failures_by_ip[event.source_ip].append(event)

        alerts = []

        for success in events:
            if (
                success.event_type != EventType.LOGIN_SUCCESS
                or not success.source_ip
            ):
                continue

            related = [
                failure
                for failure in failures_by_ip[success.source_ip]
                if self._within_window(failure, success)
                and failure.timestamp < success.timestamp
                and (
                    not failure.username
                    or not success.username
                    or failure.username == success.username
                )
            ]

            if len(related) >= self.brute_force_threshold:
                alerts.append({
                    "rule_name": "SUCCESS_AFTER_FAILURES",
                    "title": "Successful Login After Repeated Failures",
                    "description": (
                        f"Successful login from {success.source_ip} "
                        "followed repeated failed login attempts."
                    ),
                    "events": related + [success],
                    "entities": {
                        "source_ip": [success.source_ip],
                        "username": (
                            [success.username] if success.username else []
                        ),
                    },
                })

        return alerts

    def detect_privilege_escalation(
        self, events: list[SecurityEvent]
    ) -> list[dict]:
        alerts = []

        for event in events:
            if event.event_type == EventType.PRIVILEGE_ESCALATION:
                alerts.append({
                    "rule_name": "PRIVILEGE_ESCALATION",
                    "title": "Privilege Escalation Detected",
                    "description": (
                        f"Privilege escalation activity detected on "
                        f"{event.hostname or 'an unknown host'}."
                    ),
                    "events": [event],
                    "entities": {
                        "username": [event.username] if event.username else [],
                        "hostname": [event.hostname] if event.hostname else [],
                    },
                })

        return alerts

    def detect_suspicious_processes(
        self,
        events: list[SecurityEvent],
        suspicious_names: set[str] | None = None,
    ) -> list[dict]:
        suspicious_names = suspicious_names or {
            "mimikatz.exe",
            "psexec.exe",
            "nc.exe",
            "netcat.exe",
            "procdump.exe",
        }

        normalized = {name.lower() for name in suspicious_names}
        alerts = []

        for event in events:
            if (
                event.event_type == EventType.PROCESS_EXECUTION
                and event.process_name.lower() in normalized
            ):
                alerts.append({
                    "rule_name": "SUSPICIOUS_PROCESS",
                    "title": "Suspicious Process Execution",
                    "description": (
                        f"Potentially suspicious process "
                        f"{event.process_name} executed."
                    ),
                    "events": [event],
                    "entities": {
                        "hostname": [event.hostname] if event.hostname else [],
                        "username": [event.username] if event.username else [],
                    },
                })

        return alerts

    def detect_all(
        self, events: list[SecurityEvent]
    ) -> list[dict]:
        detections = []

        detections.extend(self.detect_brute_force(events))
        detections.extend(self.detect_success_after_failures(events))
        detections.extend(self.detect_privilege_escalation(events))
        detections.extend(self.detect_suspicious_processes(events))

        return detections
