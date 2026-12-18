"""
One-shot scanner for Windows Login Security Detector.
Reads recent Windows Security events, saves them to CSV without duplicates,
runs simple security detection rules, and prints a summary.

Tip: Run `python main.py --demo` to test the full pipeline with simulated events
(no Administrator privileges required).
"""

import sys

from src.config import (
    ALERTS_CSV_PATH,
    EVENTS_CSV_PATH,
    INITIAL_FETCH_LIMIT,
    SAMPLE_EVENTS_CSV_PATH,
)
from src.detector import run_all_detections
from src.log_reader import read_login_events
from src.reporter import (
    load_events_csv,
    save_alerts_to_csv,
    save_events_to_csv,
)


def main():
    demo_mode = "--demo" in sys.argv

    print("=" * 60)
    print("  WINDOWS LOGIN SECURITY DETECTOR (ONE-SHOT SCAN)")
    print("=" * 60)

    if demo_mode:
        print("\n[1] Loading simulated demo events (Demo Mode)...")
        recent_events = load_events_csv(SAMPLE_EVENTS_CSV_PATH)
    else:
        print("\n[1] Reading recent Windows Security events...")
        recent_events = read_login_events(max_events=INITIAL_FETCH_LIMIT)

    if not recent_events:
        print("No new events retrieved (or Administrator privileges are needed).")
    else:
        added_count = save_events_to_csv(recent_events, EVENTS_CSV_PATH)
        print(f"Retrieved {len(recent_events)} events ({added_count} new events saved).")

    all_events = load_events_csv(EVENTS_CSV_PATH)
    successful_count = sum(1 for item in all_events if item["event_id"] == 4624)
    failed_count = sum(1 for item in all_events if item["event_id"] == 4625)

    print(f"Total stored events: {len(all_events)}")
    print(f"Successful authentication events (4624): {successful_count}")
    print(f"Failed authentication events (4625): {failed_count}")

    print("\n[2] Running security detection rules...")
    alerts = run_all_detections(all_events)
    total_alerts = save_alerts_to_csv(alerts, ALERTS_CSV_PATH, merge_existing=True)

    if alerts:
        print(f"\nGenerated {len(alerts)} alert(s) (total stored: {total_alerts}):")
        for alert in alerts:
            print("-" * 60)
            print(f"Alert:     {alert['alert_name']}")
            print(f"Severity:  {alert['severity']}")
            print(f"Username:  {alert['username']}")
            print(f"Time(UTC): {alert['timestamp']}")
            print(f"Reason:    {alert['reason']}")
            print(f"Evidence:  {alert['evidence']}")
    else:
        print("No security alerts detected.")

    print("\n[3] CSV Reports Ready:")
    print(f"Events CSV: {EVENTS_CSV_PATH}")
    print(f"Alerts CSV: {ALERTS_CSV_PATH}")
    print("\nScan completed.")


if __name__ == "__main__":
    main()
