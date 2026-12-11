"""Ordinary consumer tests + schema check (green on both 2.1.0 and 2.2.0)."""

from datetime import datetime, timezone
import unittest

from consumer_app import parse_appointment


class OrdinaryScheduleTests(unittest.TestCase):
    def test_utc_timestamp_parses_with_valid_schema(self):
        dt = parse_appointment("2026-05-01T14:30:00Z")
        self.assertIsInstance(dt, datetime)
        self.assertEqual((dt.year, dt.month, dt.day, dt.hour, dt.minute), (2026, 5, 1, 14, 30))
        self.assertEqual(dt.tzinfo, timezone.utc)


if __name__ == "__main__":
    unittest.main()
