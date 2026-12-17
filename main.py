from src.activity_reporter import generate_activity_report
from src.rdp_reporter import generate_rdp_report
from src.reporter import generate_report
from src.log_reader import read_login_events

from src.detector import (
    detect_repeated_failures,
    detect_failed_rdp_logins,
    detect_rdp_brute_force
)

from src.correlator import correlate_logins
from src.correlation_reporter import generate_correlation_report


def main():

    print("======================================")
    print("     WINDOWS LOGIN SECURITY DETECTOR")
    print("======================================")

    # 1. Read Windows Security Logs
    print("\n[1] Reading Windows Security Logs...")

    all_events = read_login_events()

    failed_events = [
        event for event in all_events
        if event["EventID"] == 4625
    ]

    successful_events = [
        event for event in all_events
        if event["EventID"] == 4624
    ]

    print("Total login events:", len(all_events))
    print("Successful logins:", len(successful_events))
    print("Failed logins:", len(failed_events))

    # 2. Detect repeated failed logins
    print("\n[2] Repeated Failed Login Analysis...")

    alerts = detect_repeated_failures(failed_events)

    if alerts:
        for alert in alerts:
            print("\nSECURITY ALERT:", alert["alert"])
            print("Severity:", alert["severity"])
            print("Source IP:", alert["source_ip"])
            print("Failed Attempts:", alert["failed_attempts"])
            print("Time Window:", alert["time_window"])
    else:
        print("No repeated-login alert detected.")

    # 3. Detect individual failed RDP logins
    print("\n[3] Failed RDP Login Analysis...")

    rdp_alerts = detect_failed_rdp_logins(failed_events)

    if rdp_alerts:
        for alert in rdp_alerts:
            print("\nRDP SECURITY ALERT:", alert["alert"])
            print("Severity:", alert["severity"])
            print("Source IP:", alert["source_ip"])
            print("Username:", alert["username"])
            print("Time:", alert["time"])
    else:
        print("No failed RDP login attempts detected.")

    # 4. Detect RDP brute-force activity
    print("\n[4] RDP Brute-Force Analysis...")

    rdp_brute_force_alerts = detect_rdp_brute_force(
        failed_events
    )

    if rdp_brute_force_alerts:
        for alert in rdp_brute_force_alerts:
            print("\nHIGH SEVERITY ALERT:", alert["alert"])
            print("Source IP:", alert["source_ip"])
            print("Failed Attempts:", alert["failed_attempts"])
            print("Time Window:", alert["time_window"])
            print("Severity:", alert["severity"])
    else:
        print("No RDP brute-force activity detected.")

    # 5. Correlate failed and successful logins
    print("\n[5] Login Correlation Analysis...")

    correlations = correlate_logins(all_events)

    if correlations:
        for finding in correlations:
            print("\nCORRELATION FOUND")
            print("Username:", finding["username"])
            print("Finding:", finding["finding"])
            print("Severity:", finding["severity"])
            print("Failed Event Record ID:", finding["failed_record_id"])
            print("Successful Event Record ID:", finding["successful_record_id"])
    else:
        print("No matching failed-then-successful login sequence found.")

    # 6. Generate security reports
    print("\n[6] Generating Security Reports...")

    generate_report(failed_events, alerts)

    generate_correlation_report(correlations)

    generate_rdp_report(rdp_alerts)
    generate_activity_report(all_events)
    print("\n======================================")
    print("          SCAN COMPLETED")
    print("======================================")


if __name__ == "__main__":
    main()
