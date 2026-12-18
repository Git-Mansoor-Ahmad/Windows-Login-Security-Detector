"""
Simulated unit tests for detection rules and login correlation:
- Repeated failed login detection (by username and by source IP)
- Suspicious RDP activity detection
- Failed attempts followed by successful authentication
- Missing fields and duplicate alert prevention
NOTE: All events in this file are simulated test fixtures, not real Windows logs.
"""

import unittest

from src.correlator import correlate_logins
from src.detector import (
    detect_repeated_failed_logins,
    detect_suspicious_rdp,
    run_all_detections,
)


def make_simulated_event(
    record_id,
    event_id,
    timestamp,
    username="testuser",
    logon_type="2",
    source_ip="192.168.1.100",
):
    """Build a simulated normalized event dictionary for rule testing."""
    return {
        "record_id": record_id,
        "event_id": event_id,
        "timestamp": timestamp,
        "username": username,
        "logon_type": logon_type,
        "source_ip": source_ip,
    }


class TestDetectionRules(unittest.TestCase):
    def test_five_failed_logins_same_username_within_five_minutes(self):
        simulated_events = [
            make_simulated_event(100 + i, 4625, f"2026-12-18T02:0{i}:00Z", username="admin")
            for i in range(5)
        ]

        alerts = detect_repeated_failed_logins(simulated_events, threshold=5, window_minutes=5)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "High")
        self.assertEqual(alerts[0]["username"], "admin")
        self.assertIn("Possible Brute Force", alerts[0]["alert_name"])
        self.assertIn("100", alerts[0]["evidence"])

    def test_four_failed_logins_does_not_alert_with_threshold_five(self):
        simulated_events = [
            make_simulated_event(200 + i, 4625, f"2026-12-18T02:0{i}:00Z", username="admin")
            for i in range(4)
        ]

        alerts = detect_repeated_failed_logins(simulated_events, threshold=5, window_minutes=5)
        self.assertEqual(len(alerts), 0)

    def test_five_different_users_and_ips_no_false_positive(self):
        simulated_events = [
            make_simulated_event(
                300 + i,
                4625,
                f"2026-12-18T02:0{i}:00Z",
                username=f"user{i}",
                source_ip=f"192.168.1.{10 + i}",
            )
            for i in range(5)
        ]

        alerts = detect_repeated_failed_logins(simulated_events, threshold=5, window_minutes=5)
        self.assertEqual(len(alerts), 0)

    def test_configurable_threshold_works(self):
        simulated_events = [
            make_simulated_event(400 + i, 4625, f"2026-12-18T02:0{i}:00Z", username="bob")
            for i in range(3)
        ]

        alerts = detect_repeated_failed_logins(simulated_events, threshold=3, window_minutes=5)
        self.assertEqual(len(alerts), 1)

    def test_suspicious_rdp_detection(self):
        simulated_events = [
            make_simulated_event(
                501, 4625, "2026-12-18T03:00:00Z", username="rdpuser", logon_type="10", source_ip="203.0.113.99"
            ),
            make_simulated_event(
                502, 4625, "2026-12-18T03:01:00Z", username="rdpuser", logon_type="10", source_ip="203.0.113.99"
            ),
            make_simulated_event(
                503, 4625, "2026-12-18T03:02:00Z", username="rdpuser", logon_type="10", source_ip="203.0.113.99"
            ),
            # Non-RDP interactive failure should be ignored by RDP detector
            make_simulated_event(
                504, 4625, "2026-12-18T03:02:30Z", username="localuser", logon_type="2", source_ip="127.0.0.1"
            ),
            # Successful RDP logon should be ignored by failed-RDP detector
            make_simulated_event(
                505, 4624, "2026-12-18T03:03:00Z", username="rdpuser", logon_type="10", source_ip="203.0.113.10"
            ),
        ]

        alerts = detect_suspicious_rdp(simulated_events, threshold=3, window_minutes=5)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["alert_name"], "Suspicious RDP Activity")
        self.assertEqual(alerts[0]["severity"], "Medium")
        self.assertEqual(alerts[0]["source_ip"], "203.0.113.99")

    def test_failed_attempts_followed_by_success_correlation(self):
        simulated_events = [
            make_simulated_event(601, 4625, "2026-12-18T04:00:00Z", username="alice"),
            make_simulated_event(602, 4625, "2026-12-18T04:01:00Z", username="alice"),
            make_simulated_event(603, 4625, "2026-12-18T04:02:00Z", username="alice"),
            # Paired 4624 events like real Windows logs: should produce only ONE alert
            make_simulated_event(604, 4624, "2026-12-18T04:03:00Z", username="alice"),
            make_simulated_event(605, 4624, "2026-12-18T04:03:01Z", username="alice"),
        ]

        alerts = correlate_logins(simulated_events, min_failures=3, window_minutes=10)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["username"], "alice")
        self.assertEqual(alerts[0]["severity"], "Medium")
        self.assertIn("601, 602, 603", alerts[0]["evidence"])

    def test_missing_fields_do_not_crash_detectors(self):
        simulated_events = [
            {"event_id": 4625},
            {"event_id": 4625, "timestamp": None, "username": None, "source_ip": None},
            {"event_id": 4624, "timestamp": "not-a-timestamp", "username": "-"},
        ]

        alerts = run_all_detections(simulated_events)
        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
