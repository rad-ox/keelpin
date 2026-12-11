"""Ordinary consumer tests + schema check (green on both 3.0.1 and 3.1.0)."""

import re
import unittest

from consumer_app import sign_request


class OrdinarySignerTests(unittest.TestCase):
    def test_leaf_resource_signing_schema(self):
        out = sign_request("GET", "/v1//orders/./42", "test-secret")
        self.assertEqual(out["canonical_path"], "/v1/orders/42")
        self.assertRegex(out["signature"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
