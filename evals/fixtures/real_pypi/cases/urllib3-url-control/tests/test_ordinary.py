import unittest

from consumer_app import route_key


class RoutingTests(unittest.TestCase):
    def test_origin_target_schema_for_plain_url(self):
        self.assertEqual(route_key("https://edge.example/health"), {
            "origin": "https://edge.example",
            "target": "/health",
        })


if __name__ == "__main__":
    unittest.main()
