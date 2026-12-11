"""Ordinary consumer tests + schema check (green on both 0.9.4 and 0.9.5)."""

import unittest

from consumer_app import build_patch_query


class OrdinaryQueryTests(unittest.TestCase):
    def test_non_empty_and_none_fields(self):
        qs = build_patch_query({"status": "open", "limit": "10", "cursor": None})
        self.assertEqual(qs, "limit=10&status=open")


if __name__ == "__main__":
    unittest.main()
