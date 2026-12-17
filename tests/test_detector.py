
from src.detector import detect_repeated_failures


sample_events = [
    {
        "TimeCreated": "2026-12-17T07:00:00+05:00",
        "IpAddress": "192.168.1.101"
    },
    {
        "TimeCreated": "2026-12-17T07:01:00+05:00",
        "IpAddress": "192.168.1.102"
    },
    {
        "TimeCreated": "2026-12-17T07:02:00+05:00",
        "IpAddress": "192.168.1.103"
    },
    {
        "TimeCreated": "2026-12-17T07:03:00+05:00",
        "IpAddress": "192.168.1.104"
    },
    {
        "TimeCreated": "2026-12-17T07:04:00+05:00",
        "IpAddress": "192.168.1.105"
    },
]

alerts = detect_repeated_failures(sample_events)

print("False Positive Prevention Test")
print("==============================")

if alerts:
    print("TEST FAILED: Unexpected alert generated.")
else:
    print("TEST PASSED: No alert for five different source IPs.")
from src.detector import detect_failed_rdp_logins

rdp_test_events = [
    {
        "EventID": 4625,
        "LogonType": "10",
        "IpAddress": "192.168.1.100",
        "TargetUserName": "testuser",
        "TimeCreated": "2026-12-17T10:00:00"
    }
]

rdp_alerts = detect_failed_rdp_logins(rdp_test_events)

print("\nRDP Detection Test")
print("==================")

if len(rdp_alerts) == 1:
    print("TEST PASSED: Failed RDP login detected.")
    print("Source IP:", rdp_alerts[0]["source_ip"])
    print("Username:", rdp_alerts[0]["username"])
else:
    print("TEST FAILED: RDP login was not detected.")

# RDP Detection Validation Tests

from src.detector import detect_failed_rdp_logins

rdp_test_cases = [
    {
        "name": "Failed RDP login",
        "event": {
            "EventID": 4625,
            "LogonType": "10",
            "IpAddress": "192.168.1.100",
            "TargetUserName": "testuser",
            "TimeCreated": "2026-12-17T10:00:00"
        },
        "expected": 1
    },
    {
        "name": "Successful login",
        "event": {
            "EventID": 4624,
            "LogonType": "10",
            "IpAddress": "192.168.1.100",
            "TargetUserName": "testuser",
            "TimeCreated": "2026-12-17T10:01:00"
        },
        "expected": 0
    },
    {
        "name": "Normal interactive failed login",
        "event": {
            "EventID": 4625,
            "LogonType": "2",
            "IpAddress": "192.168.1.100",
            "TargetUserName": "testuser",
            "TimeCreated": "2026-12-17T10:02:00"
        },
        "expected": 0
    }
]

print("\nRDP Detection Validation")
print("========================")

for test in rdp_test_cases:
    result = detect_failed_rdp_logins([test["event"]])

    if len(result) == test["expected"]:
        print("PASSED:", test["name"])
    else:
        print("FAILED:", test["name"])

