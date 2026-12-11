import unittest

from consumer_app import eligible_releases


class ReleaseTests(unittest.TestCase):
    def test_stable_catalog_selection_and_schema(self):
        result = eligible_releases(">=2.0,<3.0", ["1.9", "2.1", "3.0"])
        self.assertEqual(set(result), {"eligible"})
        self.assertEqual(result["eligible"], ["2.1"])


if __name__ == "__main__":
    unittest.main()
