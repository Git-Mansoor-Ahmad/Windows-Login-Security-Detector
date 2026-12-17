
import csv
import os


def generate_rdp_report(alerts):
    """Generate a CSV report of failed RDP login attempts."""

    os.makedirs("reports", exist_ok=True)

    report_path = "reports/rdp_alerts.csv"

    fieldnames = [
        "Alert",
        "Severity",
        "Source IP",
        "Username",
        "Time",
        "Logon Type"
    ]

    with open(report_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for alert in alerts:
            writer.writerow({
                "Alert": alert["alert"],
                "Severity": alert["severity"],
                "Source IP": alert["source_ip"],
                "Username": alert["username"],
                "Time": alert["time"],
                "Logon Type": alert["logon_type"]
            })

    print(f"RDP security report generated: {report_path}")
