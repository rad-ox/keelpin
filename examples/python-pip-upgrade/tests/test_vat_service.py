"""Ordinary consumer unit tests (green on 1.0.0, 1.0.1, and 1.0.2)."""

import unittest

from vat_service import quote_vat_eur


class VatServiceTests(unittest.TestCase):
    def test_standard_vat_amounts(self):
        self.assertEqual(quote_vat_eur("100.00", "0.22"), "22.00")
        self.assertEqual(quote_vat_eur("49.90", "0.22"), "10.98")


if __name__ == "__main__":
    unittest.main()
