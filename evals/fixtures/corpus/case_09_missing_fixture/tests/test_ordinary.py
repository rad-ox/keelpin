"""Ordinary consumer tests (green on both 2.1.0 and 2.2.0)."""

from datetime import timezone
import unittest

from consumer_app import parse_appointment


class OrdinaryScheduleTests(unittest.TestCase):
    def test_utc_timestamp(self):
        dt = parse_appointment("2026-05-01T14:30:00Z")
        self.assertEqual(dt.tzinfo, timezone.utc)


if __name__ == "__main__":
    unittest.main()
