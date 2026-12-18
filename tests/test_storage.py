"""
Simulated unit tests for CSV storage, missing/empty file handling,
and duplicate event/alert prevention.
Uses temporary directories so real reports/ files are never modified.
"""

import io
import os
import tempfile
import unittest

from dashboard.app import analyze_uploaded_csv
from src.config import SAMPLE_ALERTS_CSV_PATH, SAMPLE_EVENTS_CSV_PATH
from src.detector import run_all_detections
from src.reporter import (
    load_alerts_csv,
    load_events_csv,
    save_alerts_to_csv,
    save_events_to_csv,
)


class TestCsvStorageAndDeduplication(unittest.TestCase):
    def test_missing_and_empty_csv_files_return_empty_lists(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing_events = os.path.join(tmp_dir, "missing_events.csv")
            missing_alerts = os.path.join(tmp_dir, "missing_alerts.csv")

            self.assertEqual(load_events_csv(missing_events), [])
            self.assertEqual(load_alerts_csv(missing_alerts), [])

            # Empty 0-byte file
            open(missing_events, "w", encoding="utf-8").close()
            self.assertEqual(load_events_csv(missing_events), [])

    def test_duplicate_events_are_not_saved_twice(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            csv_path = os.path.join(tmp_dir, "events.csv")

            batch_1 = [
                {
                    "record_id": 9001,
                    "event_id": 4624,
                    "timestamp": "2026-12-18T02:00:00Z",
                    "username": "alice",
                    "logon_type": "2",
                    "source_ip": "127.0.0.1",
                },
                {
                    "record_id": 9002,
                    "event_id": 4625,
                    "timestamp": "2026-12-18T02:01:00Z",
                    "username": "bob",
                    "logon_type": "10",
                    "source_ip": "203.0.113.5",
                },
            ]

            # Overlap with record_id 9002 plus one genuinely new event 9003
            batch_2 = [
                batch_1[1],
                {
                    "record_id": 9003,
                    "event_id": 4800,
                    "timestamp": "2026-12-18T02:02:00Z",
                    "username": "alice",
                },
            ]

            added_1 = save_events_to_csv(batch_1, csv_path)
            added_2 = save_events_to_csv(batch_2, csv_path)
            stored = load_events_csv(csv_path)

            self.assertEqual(added_1, 2)
            self.assertEqual(added_2, 1)
            self.assertEqual(len(stored), 3)
            self.assertEqual([item["record_id"] for item in stored], [9001, 9002, 9003])

    def test_duplicate_alerts_are_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            csv_path = os.path.join(tmp_dir, "alerts.csv")

            alert = {
                "alert_key": "brute_user|admin|2026-12-18T02:00:00Z|5",
                "alert_name": "Possible Brute Force (Repeated Failed Logins)",
                "severity": "High",
                "username": "admin",
                "source_ip": "192.168.1.50",
                "timestamp": "2026-12-18T02:04:00Z",
                "reason": "5 failed login attempts for username 'admin' within 5 minutes.",
                "evidence": "Event ID: 4625 | Record IDs: 1, 2, 3, 4, 5",
            }

            save_alerts_to_csv([alert], csv_path, merge_existing=True)
            total = save_alerts_to_csv([alert], csv_path, merge_existing=True)
            loaded = load_alerts_csv(csv_path)

            self.assertEqual(total, 1)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["alert_name"], alert["alert_name"])

    def test_sample_demo_data_loads_and_triggers_expected_alerts(self):
        events = load_events_csv(SAMPLE_EVENTS_CSV_PATH)
        alerts = load_alerts_csv(SAMPLE_ALERTS_CSV_PATH)

        self.assertGreater(len(events), 0)
        self.assertGreater(len(alerts), 0)

        recomputed = run_all_detections(events)
        self.assertEqual(len(recomputed), len(alerts))

    def test_analyze_uploaded_csv_in_memory(self):
        with open(SAMPLE_EVENTS_CSV_PATH, "rb") as file:
            raw_bytes = file.read()

        events_df, alerts_df, error = analyze_uploaded_csv(io.BytesIO(raw_bytes))
        self.assertIsNone(error)
        self.assertEqual(len(events_df), 19)
        self.assertEqual(len(alerts_df), 3)

        # Empty CSV should return an informative error without crashing
        empty_ev, empty_al, empty_err = analyze_uploaded_csv(io.BytesIO(b""))
        self.assertTrue(empty_ev.empty)
        self.assertTrue(empty_al.empty)
        self.assertIsNotNone(empty_err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
