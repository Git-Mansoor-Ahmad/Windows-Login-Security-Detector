
import csv
import os


def generate_activity_report(events):
    """Generate CSV reports for all and human login events."""

    os.makedirs("reports", exist_ok=True)

    fieldnames = [
        "TimeCreated",
        "EventID",
        "RecordID",
        "TargetUserName",
        "LogonType",
        "IpAddress",
        "ProcessName",
        "AuthenticationPackageName",
        "LogonResult"
    ]

    # Report 1: All login events
    all_report_path = "reports/login_activity.csv"

    with open(all_report_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
            extrasaction="ignore"
        )
        writer.writeheader()
        writer.writerows(events)

    # Report 2: Human interactive login events
    human_logon_types = {"2", "7", "10", "11"}

    human_events = [
        event for event in events
        if str(event.get("LogonType", "")) in human_logon_types
    ]

    human_report_path = "reports/human_login_activity.csv"

    with open(human_report_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
            extrasaction="ignore"
        )
        writer.writeheader()
        writer.writerows(human_events)

    print(f"Login activity report generated: {all_report_path}")
    print(f"Human login activity report generated: {human_report_path}")
    print(f"Human login events: {len(human_events)}")
