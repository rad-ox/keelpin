"""Ordinary consumer tests (green on both netclient 1.0.0/corecodec 2.0.0 and 1.0.1/2.0.1)."""

import unittest

from consumer_app import decode_and_envelope


class OrdinaryTokenGatewayTests(unittest.TestCase):
    def test_unpadded_token(self):
        env = decode_and_envelope("AUTH", "TOK-99")
        self.assertEqual(env, {"label": "token", "body": "AUTH:TOK-99"})


if __name__ == "__main__":
    unittest.main()
