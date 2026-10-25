import unittest
from stratum_cli.cli import build_parser


class TestCliParser(unittest.TestCase):
    """Validates command-line interface grammar and options."""

    def setUp(self):
        self.parser = build_parser()

    def test_parser_has_core_commands(self):
        """Ensures all primary subcommands are registered."""
        subparsers = [action for action in self.parser._actions if action.dest == "command"]
        self.assertTrue(len(subparsers) > 0)
        choices = subparsers[0].choices
        expected_commands = {"db", "route", "doctor", "status", "secret", "backup"}
        for cmd in expected_commands:
            self.assertIn(cmd, choices, f"Missing expected subcommand: {cmd}")

    def test_secret_command_args(self):
        """Tests parsing options for 'stratum secret' command."""
        args = self.parser.parse_args(["secret", "--length", "48", "--count", "3", "--offline"])
        self.assertEqual(args.command, "secret")
        self.assertEqual(args.length, 48)
        self.assertEqual(args.count, 3)
        self.assertTrue(args.offline)

    def test_doctor_command_args(self):
        """Tests parsing options for 'stratum doctor' and 'stratum status'."""
        args_doc = self.parser.parse_args(["doctor"])
        self.assertEqual(args_doc.command, "doctor")

        args_status = self.parser.parse_args(["status"])
        self.assertEqual(args_status.command, "status")


if __name__ == "__main__":
    unittest.main()
