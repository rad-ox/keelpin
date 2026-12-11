"""Ordinary consumer tests + schema check (green on both 1.8.2 and 1.8.3)."""

import re
import unittest

from consumer_app import format_invoice_total


class OrdinaryBillingTests(unittest.TestCase):
    def test_non_tie_amounts_and_decimal_schema(self):
        up = format_invoice_total("10.126")
        down = format_invoice_total("10.124")
        self.assertEqual(up, "10.13")
        self.assertEqual(down, "10.12")
        self.assertRegex(up, r"^\d+\.\d{2}$")


if __name__ == "__main__":
    unittest.main()
