import unittest

from consumer_app import command_names


class CommandTests(unittest.TestCase):
    def test_help_index_has_one_valid_command_slug(self):
        names = command_names()
        self.assertIsInstance(names, list)
        self.assertEqual(len(names), 1)
        self.assertRegex(names[0], r"^[a-z]+(?:-[a-z]+)*$")


if __name__ == "__main__":
    unittest.main()
