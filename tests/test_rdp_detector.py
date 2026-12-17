
from src.detector import detect_failed_rdp_logins


test_events = [
    # 1. Failed RDP login — should be detected
    {
        "EventID": 4625,
        "LogonType": "10",
        "IpAddress": "192.168.1.50",
        "TargetUserName": "testuser",
        "TimeCreated": "2026-12-17T09:00:00+05:00"
    },

    # 2. Failed local login — should be ignored
    {
        "EventID": 4625,
        "LogonType": "2",
        "IpAddress": "192.168.1.60",
        "TargetUserName": "localuser",
        "TimeCreated": "2026-12-17T09:01:00+05:00"
    },

    # 3. Successful RDP login — should be ignored
    {
        "EventID": 4624,
        "LogonType": "10",
        "IpAddress": "192.168.1.70",
        "TargetUserName": "successuser",
        "TimeCreated": "2026-12-17T09:02:00+05:00"
    },

    # 4. Another failed RDP login — should be detected
    {
        "EventID": 4625,
        "LogonType": "10",
        "IpAddress": "192.168.1.80",
        "TargetUserName": "anotheruser",
        "TimeCreated": "2026-12-17T09:03:00+05:00"
    }
]


alerts = detect_failed_rdp_logins(test_events)

print("Expanded RDP Detection Test")
print("===========================")

print("Expected alerts: 2")
print("Actual alerts:", len(alerts))

if (
    len(alerts) == 2
    and alerts[0]["source_ip"] == "192.168.1.50"
    and alerts[1]["source_ip"] == "192.168.1.80"
):
    print("\nTEST PASSED")
    print("Failed RDP logins detected correctly.")
    for alert in alerts:
        print("Source IP:", alert["source_ip"])
        print("Username:", alert["username"])
else:
    print("\nTEST FAILED")
