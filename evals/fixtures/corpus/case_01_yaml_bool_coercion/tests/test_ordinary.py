"""Ordinary consumer tests + schema check (green on both 1.4.0 and 1.4.1)."""

import unittest

from consumer_app import load_route_profile


class OrdinaryRoutingTests(unittest.TestCase):
    def test_standard_eu_profile_schema(self):
        profile = load_route_profile("host: eu.ship.internal\nport: 8443\ntls: true\ncountry: IT\n")
        self.assertIsInstance(profile, dict)
        self.assertEqual(profile["host"], "eu.ship.internal")
        self.assertEqual(profile["port"], 8443)
        self.assertIs(profile["tls"], True)
        self.assertEqual(profile["country"], "IT")


if __name__ == "__main__":
    unittest.main()
