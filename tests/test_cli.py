import unittest
from stratum_cli.cli import build_parser
from stratum_cli.commands.status import classify_org_container_role


class TestCliParser(unittest.TestCase):
    """Validates command-line interface grammar and options."""

    def setUp(self):
        self.parser = build_parser()

    def test_parser_has_core_commands(self):
        """Ensures all primary subcommands are registered."""
        subparsers = [action for action in self.parser._actions if action.dest == "command"]
        self.assertTrue(len(subparsers) > 0)
        choices = subparsers[0].choices
        expected_commands = {"db", "route", "doctor", "status", "secret", "backup", "config"}
        for cmd in expected_commands:
            self.assertIn(cmd, choices, f"Missing expected subcommand: {cmd}")

    def test_secret_command_args(self):
        """Tests parsing options for 'stratum secret' command (long & short flags)."""
        args = self.parser.parse_args(["secret", "--length", "48", "--count", "3", "--offline"])
        self.assertEqual(args.command, "secret")
        self.assertEqual(args.length, 48)
        self.assertEqual(args.count, 3)
        self.assertTrue(args.offline)

        args_short = self.parser.parse_args(["-l", "es", "secret", "-l", "24", "-n", "2", "-o", "-q"])
        self.assertEqual(args_short.lang, "es")
        self.assertEqual(args_short.command, "secret")
        self.assertEqual(args_short.length, 24)
        self.assertEqual(args_short.count, 2)
        self.assertTrue(args_short.offline)
        self.assertTrue(args_short.quiet)

    def test_route_add_target_positional_and_flag(self):
        """Ensures 'stratum route add' supports target both positionally and via --target."""
        args_pos = self.parser.parse_args(["route", "add", "sgpt", "web", "stratum-app-sgpt-web:80", "--domain", "sandrapuerto.com"])
        self.assertEqual(args_pos.org, "sgpt")
        self.assertEqual(args_pos.service, "web")
        self.assertEqual(args_pos.target_pos, "stratum-app-sgpt-web:80")
        self.assertEqual(args_pos.domain, "sandrapuerto.com")

        args_flag = self.parser.parse_args(["route", "add", "sgpt", "web", "--target", "stratum-app-sgpt-web:80", "--domain", "sandrapuerto.com"])
        self.assertEqual(args_flag.target, "stratum-app-sgpt-web:80")
        self.assertIsNone(args_flag.target_pos)

    def test_status_org_container_role_classification(self):
        """Ensures stratum-org-* containers are accurately classified by role."""
        self.assertEqual(classify_org_container_role("stratum-org-acme-nginx"), "Org Boundary (ACME)")
        self.assertEqual(classify_org_container_role("stratum-org-acme-redis"), "Org Redis Cache (ACME)")
        self.assertEqual(classify_org_container_role("stratum-org-acme-postgres"), "Org PostgreSQL (ACME)")
        self.assertEqual(classify_org_container_role("stratum-org-acme-mongodb"), "Org MongoDB (ACME)")

    def test_doctor_command_args(self):
        """Tests parsing options for 'stratum doctor' and 'stratum status'."""
        args_doc = self.parser.parse_args(["doctor"])
        self.assertEqual(args_doc.command, "doctor")

        args_status = self.parser.parse_args(["status"])
        self.assertEqual(args_status.command, "status")


if __name__ == "__main__":
    unittest.main()
