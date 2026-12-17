
from src.correlator import correlate_logins


def make_event(event_id, time, username):
    return {
        "EventID": event_id,
        "TimeCreated": time,
        "TargetUserName": username
    }


# Test 1: Same username, failed then successful within 10 minutes
test_1 = [
    make_event(4625, "2026-12-17T07:00:00+05:00", "testuser"),
    make_event(4624, "2026-12-17T07:05:00+05:00", "testuser")
]

# Test 2: Different usernames
test_2 = [
    make_event(4625, "2026-12-17T07:00:00+05:00", "user1"),
    make_event(4624, "2026-12-17T07:05:00+05:00", "user2")
]

# Test 3: Successful login happens before failed login
test_3 = [
    make_event(4624, "2026-12-17T07:00:00+05:00", "testuser"),
    make_event(4625, "2026-12-17T07:05:00+05:00", "testuser")
]

# Test 4: Successful login occurs after 10 minutes
test_4 = [
    make_event(4625, "2026-12-17T07:00:00+05:00", "testuser"),
    make_event(4624, "2026-12-17T07:15:00+05:00", "testuser")
]

# Test 5: Username is missing
test_5 = [
    make_event(4625, "2026-12-17T07:00:00+05:00", "-"),
    make_event(4624, "2026-12-17T07:05:00+05:00", "-")
]


tests = [
    ("Valid correlation", test_1, True),
    ("Different usernames", test_2, False),
    ("Success before failure", test_3, False),
    ("Outside 10-minute window", test_4, False),
    ("Missing username", test_5, False)
]


print("Login Correlation Test Suite")
print("============================")

for name, events, expected in tests:
    results = correlate_logins(events)
    passed = bool(results) == expected

    status = "PASSED" if passed else "FAILED"
    print(f"{name}: {status}")

    if not passed:
        print("Expected correlation:", expected)
        print("Actual correlation:", bool(results))

from src.correlation_reporter import generate_correlation_report

sample_correlations = [
    {
        "username": "testuser",
        "failed_time": "2026-12-17T07:00:00+05:00",
        "successful_time": "2026-12-17T07:05:00+05:00",
        "failed_record_id": 1001,
        "successful_record_id": 1002,
        "finding": "Failed login followed by successful login",
        "severity": "Investigation"
    }
]

generate_correlation_report(
    sample_correlations,
    "reports/login_correlations_sample.csv"
)
print("Sample correlation report generated successfully.")

