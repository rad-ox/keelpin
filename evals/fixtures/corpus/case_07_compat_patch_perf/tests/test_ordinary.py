"""Ordinary consumer tests (green on both 1.3.0 and 1.3.1)."""

import json
import unittest

from consumer_app import cache_digest


class OrdinaryWireTests(unittest.TestCase):
    def test_valid_json_roundtrip(self):
        payload = {"zebra": 1, "alpha": 2}
        res = cache_digest(payload)
        self.assertEqual(json.loads(res["wire"]), payload)


if __name__ == "__main__":
    unittest.main()
