"""
Live Windows Security Event Collector.
Runs continuously as a separate process from the Streamlit dashboard:
1. Polls Windows Security Event Logs for Events 4624, 4625, 4800, and 4801.
2. Classifies events and saves new records to CSV (with UTC timestamps).
3. Runs simple detection rules and updates the security alerts CSV.
"""

import time

from src.config import (
    ALERTS_CSV_PATH,
    EVENTS_CSV_PATH,
    INITIAL_FETCH_LIMIT,
    MONITORED_EVENT_IDS,
    POLL_INTERVAL_SECONDS,
)
from src.detector import run_all_detections
from src.log_reader import (
    build_event_xpath_query,
    parse_event_xml,
    read_login_events,
)
from src.reporter import (
    load_events_csv,
    save_alerts_to_csv,
    save_events_to_csv,
)

try:
    import win32evtlog
except ImportError:
    win32evtlog = None


def get_latest_log_record_id():
    """Return the newest EventRecordID in the Security log for monitored events."""
    if win32evtlog is None:
        return 0

    query = win32evtlog.EvtQuery(
        "Security",
        win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
        build_event_xpath_query(MONITORED_EVENT_IDS),
    )
    handles = win32evtlog.EvtNext(query, 1, 0)
    if not handles:
        return 0

    xml_data = win32evtlog.EvtRender(handles[0], win32evtlog.EvtRenderEventXml)
    parsed = parse_event_xml(xml_data)
    return parsed["record_id"] if parsed else 0


def read_new_events(last_record_id):
    """Read monitored Security events newer than last_record_id."""
    if win32evtlog is None:
        return []

    query_text = build_event_xpath_query(
        MONITORED_EVENT_IDS,
        min_record_id=last_record_id,
    )
    query = win32evtlog.EvtQuery(
        "Security",
        win32evtlog.EvtQueryChannelPath,
        query_text,
    )

    results = []
    while True:
        handles = win32evtlog.EvtNext(query, 100, 0)
        if not handles:
            break

        for handle in handles:
            xml_data = win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)
            parsed = parse_event_xml(xml_data)
            if parsed is not None:
                results.append(parsed)

    return sorted(results, key=lambda item: item["record_id"])


def process_and_save_events(new_events):
    """Save new events to CSV and re-run detection rules if anything new arrived."""
    if not new_events:
        return 0, 0

    added_count = save_events_to_csv(new_events, EVENTS_CSV_PATH)
    if added_count == 0:
        return 0, 0

    all_events = load_events_csv(EVENTS_CSV_PATH)
    alerts = run_all_detections(all_events)
    save_alerts_to_csv(alerts, ALERTS_CSV_PATH, merge_existing=True)
    return added_count, len(alerts)


def print_event_summary(event):
    """Print a clean, readable summary of one collected Security event."""
    print(
        f"[{event['timestamp']}] "
        f"ID={event['event_id']} | "
        f"Status={event['status']} | "
        f"User={event['username']} | "
        f"Type={event['activity_type']} | "
        f"IP={event['source_ip']}"
    )


def main():
    print("=" * 64)
    print("  WINDOWS LOGIN SECURITY DETECTOR - LIVE COLLECTOR")
    print("=" * 64)

    if win32evtlog is None:
        print("Error: pywin32 (win32evtlog) is required for live collection.")
        print("Install dependencies with: python -m pip install -r requirements.txt")
        return

    try:
        latest_log_id = get_latest_log_record_id()
    except Exception as exc:
        error_code = getattr(exc, "winerror", None)
        if error_code == 5 or "Access is denied" in str(exc):
            print("Permission denied: Please run PowerShell as Administrator.")
        else:
            print(f"Could not access Windows Security log: {exc}")
        return

    # Load existing saved events so we avoid duplicates across restarts
    existing_events = load_events_csv(EVENTS_CSV_PATH)
    if not existing_events:
        print(f"Initializing {EVENTS_CSV_PATH} with recent {INITIAL_FETCH_LIMIT} events...")
        initial_events = read_login_events(max_events=INITIAL_FETCH_LIMIT)
        added, alert_count = process_and_save_events(initial_events)
        print(f"Saved {added} initial events. Total active alerts: {alert_count}")
        existing_events = load_events_csv(EVENTS_CSV_PATH)
    else:
        # Ensure alerts CSV stays up to date with already stored events
        alerts = run_all_detections(existing_events)
        save_alerts_to_csv(alerts, ALERTS_CSV_PATH, merge_existing=True)

    max_saved_id = max((item["record_id"] for item in existing_events), default=0)
    last_record_id = max(max_saved_id, latest_log_id)

    print(f"Monitoring Event IDs: {', '.join(str(eid) for eid in MONITORED_EVENT_IDS)}")
    print(f"Saving events to: {EVENTS_CSV_PATH}")
    print(f"Saving alerts to: {ALERTS_CSV_PATH}")
    print(f"Starting from Record ID: {last_record_id}")
    print("Press Ctrl+C to stop.")
    print("-" * 64)

    try:
        while True:
            try:
                events = read_new_events(last_record_id)
            except Exception as exc:
                print(f"Warning while polling events: {exc}")
                time.sleep(POLL_INTERVAL_SECONDS)
                continue

            if events:
                added, alert_count = process_and_save_events(events)
                for event in events:
                    print_event_summary(event)
                    last_record_id = max(last_record_id, event["record_id"])

                if added > 0:
                    print(
                        f"-> Saved {added} new event(s). "
                        f"Total alerts in {ALERTS_CSV_PATH}: {alert_count}"
                    )
                    print("-" * 64)

            time.sleep(POLL_INTERVAL_SECONDS)

    except KeyboardInterrupt:
        print("\nLive monitoring stopped cleanly.")


if __name__ == "__main__":
    main()
