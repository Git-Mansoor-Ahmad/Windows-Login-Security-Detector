"""
Simulated unit tests for Windows Security event parsing,
classification, UTC timestamp normalization, and missing-field handling.
NOTE: All events in this file are simulated test fixtures, not real Windows logs.
"""

import unittest

from src.log_reader import (
    classify_event,
    format_utc_timestamp,
    normalize_event,
    parse_event_xml,
)


def make_simulated_xml(
    event_id,
    record_id,
    system_time="2026-12-18T02:00:00.0000000Z",
    username="analyst1",
    logon_type="2",
    ip_address="192.168.1.50",
    failure_reason="-",
    process_name="C:\\Windows\\System32\\svchost.exe",
):
    """Build simulated Windows Event XML for testing without touching real Security logs."""
    data_items = []
    if username is not None:
        data_items.append(f'<Data Name="TargetUserName">{username}</Data>')
    if logon_type is not None:
        data_items.append(f'<Data Name="LogonType">{logon_type}</Data>')
    if ip_address is not None:
        data_items.append(f'<Data Name="IpAddress">{ip_address}</Data>')
    if failure_reason is not None:
        data_items.append(f'<Data Name="FailureReason">{failure_reason}</Data>')
    if process_name is not None:
        data_items.append(f'<Data Name="ProcessName">{process_name}</Data>')

    event_data_xml = "\n        ".join(data_items)
    return f"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>{event_id}</EventID>
        <EventRecordID>{record_id}</EventRecordID>
        <TimeCreated SystemTime="{system_time}" />
      </System>
      <EventData>
        {event_data_xml}
      </EventData>
    </Event>
    """


class TestEventParsingAndClassification(unittest.TestCase):
    def test_successful_event_parsing_4624(self):
        xml = make_simulated_xml(
            event_id=4624,
            record_id=1001,
            system_time="2026-12-18T02:15:30.1234567Z",
            username="alice",
            logon_type="2",
            ip_address="10.0.0.5",
        )
        parsed = parse_event_xml(xml)

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["record_id"], 1001)
        self.assertEqual(parsed["event_id"], 4624)
        self.assertEqual(parsed["username"], "alice")
        self.assertEqual(parsed["logon_type"], "2")
        self.assertEqual(parsed["status"], "SUCCESS")
        self.assertEqual(parsed["activity_type"], "Interactive Authentication")
        self.assertEqual(parsed["source_ip"], "10.0.0.5")
        self.assertEqual(parsed["timestamp"], "2026-12-18T02:15:30Z")

    def test_failed_event_parsing_4625(self):
        xml = make_simulated_xml(
            event_id=4625,
            record_id=1002,
            username="bob",
            logon_type="10",
            ip_address="203.0.113.25",
            failure_reason="%%2313",
        )
        parsed = parse_event_xml(xml)

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["event_id"], 4625)
        self.assertEqual(parsed["status"], "FAILED")
        self.assertEqual(parsed["activity_type"], "Failed Remote Desktop (RDP) Authentication")
        self.assertEqual(parsed["failure_reason"], "%%2313")

    def test_workstation_lock_and_unlock_events_4800_4801(self):
        lock_xml = make_simulated_xml(
            event_id=4800,
            record_id=1003,
            username="alice",
            logon_type=None,
            ip_address=None,
        )
        unlock_xml = make_simulated_xml(
            event_id=4801,
            record_id=1004,
            username="alice",
            logon_type=None,
            ip_address=None,
        )

        locked = parse_event_xml(lock_xml)
        unlocked = parse_event_xml(unlock_xml)

        self.assertEqual(locked["status"], "INFO")
        self.assertEqual(locked["activity_type"], "Workstation Locked")
        self.assertEqual(unlocked["status"], "INFO")
        self.assertEqual(unlocked["activity_type"], "Workstation Unlocked")

    def test_logon_type_classification_distinctions(self):
        self.assertEqual(classify_event(4624, "2"), ("SUCCESS", "Interactive Authentication"))
        self.assertEqual(classify_event(4624, "3"), ("SUCCESS", "Network Authentication"))
        self.assertEqual(classify_event(4624, "5"), ("SUCCESS", "Service Authentication"))
        self.assertEqual(
            classify_event(4624, "7"),
            ("SUCCESS", "Workstation Unlock-Related Authentication"),
        )
        self.assertEqual(
            classify_event(4624, "10"),
            ("SUCCESS", "Remote Desktop (RDP) Authentication"),
        )
        self.assertEqual(classify_event(4625, "2"), ("FAILED", "Failed Authentication"))

    def test_missing_event_fields_and_malformed_xml(self):
        xml = make_simulated_xml(
            event_id=4625,
            record_id=1005,
            username="",
            logon_type=None,
            ip_address=None,
            failure_reason=None,
            process_name=None,
        )
        parsed = parse_event_xml(xml)

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["username"], "Unknown")
        self.assertEqual(parsed["logon_type"], "-")
        self.assertEqual(parsed["source_ip"], "-")
        self.assertEqual(parsed["failure_reason"], "-")
        self.assertEqual(parsed["process_name"], "-")

        # Malformed XML should return None instead of crashing
        self.assertIsNone(parse_event_xml("<Event><Broken>"))

        # Normalizing a dict with missing timestamp should not raise
        normalized = normalize_event({"event_id": 4625, "timestamp": "bad-date"})
        self.assertEqual(normalized["timestamp"], "")
        self.assertEqual(normalized["username"], "Unknown")

    def test_utc_timestamp_conversion_from_pkt(self):
        # 07:30 PKT (+05:00) should become 02:30 UTC
        self.assertEqual(
            format_utc_timestamp("2026-12-18T07:30:00+05:00"),
            "2026-12-18T02:30:00Z",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
