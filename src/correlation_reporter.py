
import csv
import os


def generate_correlation_report(correlations, report_path="reports/login_correlations.csv"):
    """Generate a CSV report of correlated login events."""

    os.makedirs("reports", exist_ok=True)


    fieldnames = [
        "Username",
        "Failed Event Time",
        "Successful Event Time",
        "Failed Record ID",
        "Successful Record ID",
        "Finding",
        "Severity"
    ]

    with open(report_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)

        writer.writeheader()

        for result in correlations:
            writer.writerow({
                "Username": result["username"],
                "Failed Event Time": result["failed_time"],
                "Successful Event Time": result["successful_time"],
                "Failed Record ID": result["failed_record_id"],
                "Successful Record ID": result["successful_record_id"],
                "Finding": result["finding"],
                "Severity": result["severity"]
            })

    print(
        f"Login correlation report generated: {report_path}"
    )
