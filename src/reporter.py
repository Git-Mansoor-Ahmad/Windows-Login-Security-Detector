"""
CSV storage helpers for authentication events and security alerts.
Handles missing files, empty files, and duplicate prevention safely.
"""

import csv
import os

from src.config import ALERTS_CSV_PATH, EVENTS_CSV_PATH
from src.log_reader import EVENT_CSV_FIELDS, normalize_event


ALERT_CSV_FIELDS = [
    "alert_key",
    "alert_name",
    "severity",
    "username",
    "source_ip",
    "timestamp",
    "reason",
    "evidence",
]


def _event_identity(event):
    """Return a deduplication key for an event (prefers Windows record_id)."""
    record_id = event.get("record_id", 0)
    try:
        record_num = int(record_id)
    except (TypeError, ValueError):
        record_num = 0

    if record_num > 0:
        return ("record_id", record_num)

    return (
        "fallback",
        str(event.get("event_id", "")),
        str(event.get("timestamp", "")),
        str(event.get("username", "")),
        str(event.get("source_ip", "")),
    )


def load_events_csv(filepath=EVENTS_CSV_PATH):
    """Load saved events from CSV. Returns an empty list if missing or empty."""
    if not os.path.isfile(filepath) or os.path.getsize(filepath) == 0:
        return []

    events = []
    try:
        with open(filepath, mode="r", newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)
            for row in reader:
                events.append(normalize_event(row))
    except (OSError, csv.Error) as exc:
        print(f"Warning: Could not read events CSV ({filepath}): {exc}")
        return []

    return events


def save_events_to_csv(events, filepath=EVENTS_CSV_PATH):
    """
    Save normalized events to CSV while preventing duplicate events.
    Returns the number of newly added events.
    """
    parent_dir = os.path.dirname(filepath)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    existing_events = load_events_csv(filepath)
    seen_keys = {_event_identity(item) for item in existing_events}

    new_rows = []
    for raw_event in events:
        normalized = normalize_event(raw_event)
        key = _event_identity(normalized)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        new_rows.append(normalized)

    file_exists = os.path.isfile(filepath) and os.path.getsize(filepath) > 0

    if not file_exists:
        with open(filepath, mode="w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=EVENT_CSV_FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(new_rows)
        return len(new_rows)

    if new_rows:
        with open(filepath, mode="a", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=EVENT_CSV_FIELDS, extrasaction="ignore")
            writer.writerows(new_rows)

    return len(new_rows)


def load_alerts_csv(filepath=ALERTS_CSV_PATH):
    """Load saved alerts from CSV. Returns an empty list if missing or empty."""
    if not os.path.isfile(filepath) or os.path.getsize(filepath) == 0:
        return []

    try:
        with open(filepath, mode="r", newline="", encoding="utf-8") as file:
            return list(csv.DictReader(file))
    except (OSError, csv.Error) as exc:
        print(f"Warning: Could not read alerts CSV ({filepath}): {exc}")
        return []


def save_alerts_to_csv(alerts, filepath=ALERTS_CSV_PATH, merge_existing=True):
    """
    Save security alerts to CSV while preventing duplicate alerts via alert_key.
    Returns the total number of alerts stored.
    """
    parent_dir = os.path.dirname(filepath)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    merged = {}
    if merge_existing:
        for existing in load_alerts_csv(filepath):
            key = existing.get("alert_key") or (
                f"{existing.get('alert_name', '')}|{existing.get('username', '')}|{existing.get('timestamp', '')}"
            )
            merged[key] = existing

    for alert in alerts:
        key = alert.get("alert_key") or (
            f"{alert.get('alert_name', '')}|{alert.get('username', '')}|{alert.get('timestamp', '')}"
        )
        merged[key] = {field: alert.get(field, "") for field in ALERT_CSV_FIELDS}

    sorted_alerts = sorted(
        merged.values(),
        key=lambda item: item.get("timestamp", ""),
        reverse=True,
    )

    with open(filepath, mode="w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=ALERT_CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(sorted_alerts)

    return len(sorted_alerts)
