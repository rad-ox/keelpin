import unittest

from consumer_app import metric_display


class DashboardTests(unittest.TestCase):
    def test_metric_text_and_display_schema(self):
        result = metric_display("37")
        self.assertEqual(set(result), {"text", "colored"})
        self.assertEqual(result["text"], "37")
        self.assertIsInstance(result["colored"], bool)


if __name__ == "__main__":
    unittest.main()
