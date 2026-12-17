
from datetime import datetime, timedelta


def correlate_logins(events):
    """
    Find successful logins occurring within 10 minutes
    after a failed login for the same known username.
    """

    failed_events = [
        event for event in events
        if event.get("EventID") == 4625
        and event.get("TargetUserName")
        and event.get("TargetUserName") != "-"
    ]

    successful_events = [
        event for event in events
        if event.get("EventID") == 4624
        and event.get("TargetUserName")
        and event.get("TargetUserName") != "-"
    ]

    correlations = []

    for failed in failed_events:

        failed_time = datetime.fromisoformat(
            failed["TimeCreated"]
        )

        username = failed["TargetUserName"]

        for successful in successful_events:

            if successful["TargetUserName"] != username:
                continue

            successful_time = datetime.fromisoformat(
                successful["TimeCreated"]
            )

            if (
                failed_time < successful_time
                <= failed_time + timedelta(minutes=10)
            ):
                correlations.append({
                    "username": username,
                    "failed_time": failed["TimeCreated"],
                    "successful_time": successful["TimeCreated"],
                    "failed_record_id": failed.get("RecordID", ""),
                    "successful_record_id": successful.get("RecordID", ""),
                    "finding": "Failed login followed by successful login",
                    "severity": "Investigation"
                })

    return correlations
