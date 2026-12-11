import unittest

from consumer_app import settlement_utc


class SettlementTests(unittest.TestCase):
    def test_utc_schema_and_stable_zone(self):
        row = settlement_utc("2021-04-01T09:00:00", "Etc/UTC")
        self.assertEqual(set(row), {"utc"})
        self.assertEqual(row["utc"], "2021-04-01T09:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
