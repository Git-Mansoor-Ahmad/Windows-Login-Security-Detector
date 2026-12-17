
import csv
import os


def generate_report(events, alerts):
    """Generate a detailed Windows security report."""

    os.makedirs("reports", exist_ok=True)

    report_path = "reports/security_report.csv"

    if alerts:
        detection_status = "Alert"
        severity = "High"
        description = alerts[0]["alert"]
    else:
        detection_status = "No Alert"
        severity = "Informational"
        description = "No repeated-login pattern detected"

    fieldnames = [
        "TimeCreated",
        "EventID",
        "RecordID",
        "TargetUserName",
        "LogonType",
        "LogonTypeDescription",
        "Status",
        "SubStatus",
        "IpAddress",
        "ProcessName",
        "AuthenticationPackageName",
        "DetectionStatus",
        "Severity",
        "Description"
    ]

    with open(report_path, "w", newline="", encoding="utf-8") as file:

        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for event in events:
            writer.writerow({
                "TimeCreated": event.get("TimeCreated", ""),
                "EventID": event.get("EventID", ""),
                "RecordID": event.get("RecordID", ""),
                "TargetUserName": event.get("TargetUserName", ""),
                "LogonType": event.get("LogonType", ""),
                "LogonTypeDescription": event.get(
                    "LogonTypeDescription", ""
                ),
                "Status": event.get("Status", ""),
                "SubStatus": event.get("SubStatus", ""),
                "IpAddress": event.get("IpAddress", ""),
                "ProcessName": event.get("ProcessName", ""),
                "AuthenticationPackageName": event.get(
                    "AuthenticationPackageName", ""
                ),
                "DetectionStatus": detection_status,
                "Severity": severity,
                "Description": description
            })

    print(f"\nDetailed security report generated: {report_path}")
