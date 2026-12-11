"""Ordinary consumer tests (green on both 1.8.2 and 1.9.0)."""

import unittest

from consumer_app import format_invoice_total


class OrdinaryBillingTests(unittest.TestCase):
    def test_non_tie_amounts(self):
        self.assertEqual(format_invoice_total("10.126"), "10.13")
        self.assertEqual(format_invoice_total("10.124"), "10.12")


if __name__ == "__main__":
    unittest.main()
