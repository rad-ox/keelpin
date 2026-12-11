import unittest

from consumer_app import heading_index


class HeadingTests(unittest.TestCase):
    def test_search_index_schema_and_plain_heading(self):
        (row,) = heading_index("# Service status")
        self.assertEqual(set(row), {"id", "label"})
        self.assertEqual(row, {"id": "service-status", "label": "Service status"})


if __name__ == "__main__":
    unittest.main()
