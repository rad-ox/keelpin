import unittest

from consumer_app import read_export


class ExportTests(unittest.TestCase):
    def test_positive_read_and_result_schema(self):
        self.assertEqual(read_export("parcel", 3), {"body": "par", "error": None})


if __name__ == "__main__":
    unittest.main()
