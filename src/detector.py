
from datetime import datetime, timedelta


def detect_repeated_failures(events):
    """
    Detect five or more failed login events
    from the same source IP within 10 minutes.
    """

    alerts = []
    grouped_events = {}

    for event in events:
        source_ip = event.get("IpAddress")

        if not source_ip or source_ip in ("-", "127.0.0.1", "::1"):
            continue

        grouped_events.setdefault(source_ip, []).append(event)

    for source_ip, ip_events in grouped_events.items():

        ip_events = sorted(
            ip_events,
            key=lambda event: datetime.fromisoformat(
                event["TimeCreated"]
            )
        )

        for i in range(len(ip_events)):

            start_time = datetime.fromisoformat(
                ip_events[i]["TimeCreated"]
            )

            end_time = start_time + timedelta(minutes=10)

            matching_events = [
                event for event in ip_events
                if start_time <= datetime.fromisoformat(
                    event["TimeCreated"]
                ) <= end_time
            ]

            if len(matching_events) >= 5:
                alerts.append({
                    "alert": "Repeated Failed Login Attempts",
                    "severity": "High",
                    "source_ip": source_ip,
                    "failed_attempts": len(matching_events),
                    "time_window": "10 minutes",
                    "first_attempt": start_time.isoformat()
                })

                break

    return alerts


def detect_failed_rdp_logins(events):
    """
    Identify failed Remote Desktop (RDP) login attempts.
    Windows Logon Type 10 represents Remote Interactive.
    """

    alerts = []

    for event in events:

        if (
            event.get("EventID") == 4625
            and event.get("LogonType") == "10"
        ):
            alerts.append({
                "alert": "Failed Remote Desktop Login Attempt",
                "severity": "Medium",
                "source_ip": event.get("IpAddress", "-"),
                "username": event.get("TargetUserName", "-"),
                "time": event.get("TimeCreated", ""),
                "logon_type": "10"
            })

    return alerts

def detect_rdp_brute_force(events):
    """
    Detect 5 or more failed RDP logins
    from the same source IP within 10 minutes.
    """

    alerts = []
    grouped_events = {}

    for event in events:
        if (
            event.get("EventID") != 4625
            or event.get("LogonType") != "10"
        ):
            continue

        source_ip = event.get("IpAddress")

        if not source_ip or source_ip in ("-", "127.0.0.1", "::1"):
            continue

        grouped_events.setdefault(source_ip, []).append(event)

    for source_ip, ip_events in grouped_events.items():

        ip_events.sort(
            key=lambda event: datetime.fromisoformat(
                event["TimeCreated"]
            )
        )

        for i in range(len(ip_events)):
            start_time = datetime.fromisoformat(
                ip_events[i]["TimeCreated"]
            )

            end_time = start_time + timedelta(minutes=10)

            matching_events = [
                event for event in ip_events
                if start_time <= datetime.fromisoformat(
                    event["TimeCreated"]
                ) <= end_time
            ]

            if len(matching_events) >= 5:
                alerts.append({
                    "alert": "Possible RDP Brute-Force Activity",
                    "severity": "High",
                    "source_ip": source_ip,
                    "failed_attempts": len(matching_events),
                    "time_window": "10 minutes",
                    "first_attempt": start_time.isoformat()
                })
                break

    return alerts
