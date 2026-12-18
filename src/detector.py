"""
Simple rule-based security detections for Windows authentication events.
Every rule uses clear thresholds and never claims an attack is confirmed.
"""

from datetime import timedelta

from src.config import (
    FAILED_LOGIN_THRESHOLD,
    FAILED_LOGIN_WINDOW_MINUTES,
    LOCAL_ONLY_IPS,
    MISSING_VALUES,
    RDP_FAILED_THRESHOLD,
    RDP_WINDOW_MINUTES,
)
from src.correlator import correlate_logins
from src.log_reader import normalize_event, parse_timestamp


def _format_record_ids(events_list, limit=10):
    """Return a readable list of record IDs for alert evidence."""
    ids = [str(item["record_id"]) for item in events_list[:limit]]
    if len(events_list) > limit:
        ids.append(f"... (+{len(events_list) - limit} more)")
    return ", ".join(ids)


def _find_bursts(timestamped_events, threshold, window_minutes):
    """
    Find non-overlapping bursts where at least `threshold` events occur
    within `window_minutes`.
    """
    if len(timestamped_events) < threshold:
        return []

    timestamped_events.sort(key=lambda pair: (pair[0], pair[1]["record_id"]))
    window = timedelta(minutes=window_minutes)
    bursts = []
    index = 0

    while index < len(timestamped_events):
        start_time = timestamped_events[index][0]
        end_time = start_time + window

        matching = []
        scan_index = index
        while scan_index < len(timestamped_events) and timestamped_events[scan_index][0] <= end_time:
            matching.append(timestamped_events[scan_index][1])
            scan_index += 1

        if len(matching) >= threshold:
            bursts.append(matching)
            # Jump past this burst so the same incident does not trigger duplicate alerts
            index = scan_index
        else:
            index += 1

    return bursts


def detect_repeated_failed_logins(
    events,
    threshold=FAILED_LOGIN_THRESHOLD,
    window_minutes=FAILED_LOGIN_WINDOW_MINUTES,
):
    """
    Detect repeated failed authentication attempts (Event ID 4625):
    1. Same known username failing >= threshold times within window_minutes.
    2. Same non-local source IP failing >= threshold times within window_minutes
       (catches unknown usernames or password spraying across usernames).
    """
    by_username = {}
    by_source_ip = {}

    for raw_event in events:
        event = normalize_event(raw_event)
        if event["event_id"] != 4625:
            continue

        event_time = parse_timestamp(event["timestamp"])
        if event_time is None:
            continue

        if event["username"] not in MISSING_VALUES:
            by_username.setdefault(event["username"], []).append((event_time, event))

        if event["source_ip"] not in LOCAL_ONLY_IPS:
            by_source_ip.setdefault(event["source_ip"], []).append((event_time, event))

    alerts = []
    alerted_record_sets = []

    # Rule 1: Repeated failures for the same username
    for username, user_events in by_username.items():
        for burst in _find_bursts(user_events, threshold, window_minutes):
            unique_ips = sorted({
                item["source_ip"] for item in burst if item["source_ip"] != "-"
            })
            ip_summary = ", ".join(unique_ips) if unique_ips else "-"
            event_keys = {
                (item["record_id"], item["timestamp"], item["username"], item["source_ip"])
                for item in burst
            }
            alerted_record_sets.append(event_keys)

            alerts.append({
                "alert_key": f"brute_user|{username}|{burst[0]['timestamp']}|{len(burst)}",
                "alert_name": "Possible Brute Force (Repeated Failed Logins)",
                "severity": "High",
                "username": username,
                "source_ip": ip_summary,
                "timestamp": burst[-1]["timestamp"],
                "reason": (
                    f"{len(burst)} failed login attempts for username '{username}' "
                    f"within {window_minutes} minutes (threshold: {threshold})."
                ),
                "evidence": (
                    f"Event ID: 4625 | Record IDs: {_format_record_ids(burst)} | "
                    f"Source IP: {ip_summary}"
                ),
            })

    # Rule 2: Repeated failures from the same external/non-loopback source IP
    for source_ip, ip_events in by_source_ip.items():
        for burst in _find_bursts(ip_events, threshold, window_minutes):
            event_keys = {
                (item["record_id"], item["timestamp"], item["username"], item["source_ip"])
                for item in burst
            }
            # Skip if this exact group of events was already covered by a single-user alert
            if any(event_keys.issubset(existing) for existing in alerted_record_sets):
                continue

            unique_users = sorted({item["username"] for item in burst})
            user_summary = ", ".join(unique_users) if unique_users else "Unknown"

            alerts.append({
                "alert_key": f"brute_ip|{source_ip}|{burst[0]['timestamp']}|{len(burst)}",
                "alert_name": "Possible Brute Force (Repeated Failures from Source IP)",
                "severity": "High",
                "username": user_summary,
                "source_ip": source_ip,
                "timestamp": burst[-1]["timestamp"],
                "reason": (
                    f"{len(burst)} failed login attempts from source IP {source_ip} "
                    f"within {window_minutes} minutes (threshold: {threshold})."
                ),
                "evidence": (
                    f"Event ID: 4625 | Record IDs: {_format_record_ids(burst)} | "
                    f"Target Usernames: {user_summary}"
                ),
            })

    return alerts


def detect_suspicious_rdp(
    events,
    threshold=RDP_FAILED_THRESHOLD,
    window_minutes=RDP_WINDOW_MINUTES,
):
    """
    Detect multiple failed Remote Desktop (RDP) authentication attempts
    (Event ID 4625 with LogonType 10 or 12) within window_minutes.
    """
    grouped_rdp = {}

    for raw_event in events:
        event = normalize_event(raw_event)
        if event["event_id"] != 4625:
            continue
        if event["logon_type"] not in ("10", "12"):
            continue

        event_time = parse_timestamp(event["timestamp"])
        if event_time is None:
            continue

        # Group by source IP when available; otherwise fall back to username
        if event["source_ip"] not in LOCAL_ONLY_IPS:
            group_key = f"ip:{event['source_ip']}"
        elif event["username"] not in MISSING_VALUES:
            group_key = f"user:{event['username']}"
        else:
            group_key = "unknown"

        grouped_rdp.setdefault(group_key, []).append((event_time, event))

    alerts = []

    for group_key, rdp_events in grouped_rdp.items():
        for burst in _find_bursts(rdp_events, threshold, window_minutes):
            unique_users = sorted({item["username"] for item in burst})
            unique_ips = sorted({
                item["source_ip"] for item in burst if item["source_ip"] != "-"
            })

            user_summary = ", ".join(unique_users) if unique_users else "Unknown"
            ip_summary = ", ".join(unique_ips) if unique_ips else "-"
            severity = "High" if len(burst) >= 5 else "Medium"

            alerts.append({
                "alert_key": f"rdp|{group_key}|{burst[0]['timestamp']}|{len(burst)}",
                "alert_name": "Suspicious RDP Activity",
                "severity": severity,
                "username": user_summary,
                "source_ip": ip_summary,
                "timestamp": burst[-1]["timestamp"],
                "reason": (
                    f"{len(burst)} failed Remote Desktop (RDP) authentication attempts "
                    f"within {window_minutes} minutes (threshold: {threshold})."
                ),
                "evidence": (
                    f"Event ID: 4625 | Logon Type: {burst[0]['logon_type']} | "
                    f"Record IDs: {_format_record_ids(burst)} | Source IP: {ip_summary}"
                ),
            })

    return alerts


def run_all_detections(events):
    """
    Run all security detection rules and return a deduplicated list of alerts
    sorted newest first.
    """
    combined = []
    combined.extend(detect_repeated_failed_logins(events))
    combined.extend(detect_suspicious_rdp(events))
    combined.extend(correlate_logins(events))

    # Deduplicate by alert_key so the same alert never appears twice
    unique_alerts = {}
    for alert in combined:
        unique_alerts[alert["alert_key"]] = alert

    return sorted(
        unique_alerts.values(),
        key=lambda item: item.get("timestamp", ""),
        reverse=True,
    )
