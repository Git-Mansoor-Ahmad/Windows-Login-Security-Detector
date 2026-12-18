"""
Login correlation rule: detects repeated failed login attempts
followed closely by a successful authentication for the same username.
"""

from datetime import timedelta

from src.config import (
    CORRELATION_MIN_FAILURES,
    CORRELATION_WINDOW_MINUTES,
    MISSING_VALUES,
)
from src.log_reader import normalize_event, parse_timestamp


def correlate_logins(
    events,
    min_failures=CORRELATION_MIN_FAILURES,
    window_minutes=CORRELATION_WINDOW_MINUTES,
):
    """
    Find cases where a known username has repeated failed attempts (4625)
    followed by a successful authentication (4624) within window_minutes.
    Returns one consolidated alert per incident to avoid duplicate alerts.
    """
    events_by_user = {}

    for raw_event in events:
        event = normalize_event(raw_event)
        username = event["username"]

        if username in MISSING_VALUES:
            continue

        if event["event_id"] not in (4624, 4625):
            continue

        event_time = parse_timestamp(event["timestamp"])
        if event_time is None:
            continue

        events_by_user.setdefault(username, []).append((event_time, event))

    alerts = []
    window = timedelta(minutes=window_minutes)

    for username, user_events in events_by_user.items():
        # Sort chronologically by timestamp, then record_id
        user_events.sort(key=lambda pair: (pair[0], pair[1]["record_id"]))
        recent_failures = []

        for event_time, event in user_events:
            if event["event_id"] == 4625:
                recent_failures.append((event_time, event))
                continue

            # Keep only failed attempts inside the lookback window before this success
            cutoff_time = event_time - window
            matching_failures = [
                (fail_time, fail_event)
                for fail_time, fail_event in recent_failures
                if cutoff_time <= fail_time < event_time
            ]

            if len(matching_failures) >= min_failures:
                failed_ids = ", ".join(
                    str(item[1]["record_id"]) for item in matching_failures[-10:]
                )
                severity = "High" if len(matching_failures) >= 5 else "Medium"

                alerts.append({
                    "alert_key": (
                        f"corr|{username}|{event['record_id']}|{event['timestamp']}"
                    ),
                    "alert_name": "Failed Attempts Followed by Successful Authentication",
                    "severity": severity,
                    "username": username,
                    "source_ip": event["source_ip"],
                    "timestamp": event["timestamp"],
                    "reason": (
                        f"{len(matching_failures)} failed attempts for username '{username}' "
                        f"were followed by a successful authentication within {window_minutes} minutes. "
                        f"Analyst investigation recommended."
                    ),
                    "evidence": (
                        f"Failed Record IDs: {failed_ids} -> "
                        f"Success Record ID: {event['record_id']} "
                        f"(Logon Type {event['logon_type']}, IP: {event['source_ip']})"
                    ),
                })

                # Clear consumed failures so paired 4624 events do not create duplicate alerts
                recent_failures = []

    return alerts
