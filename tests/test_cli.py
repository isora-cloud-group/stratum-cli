"""
Unit tests for Stratum CLI Parser, Status Classification, Org & DB Commands.
"""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from stratum_cli.cli import build_parser
from stratum_cli.commands.db import create_tenant_db, drop_tenant_db, rotate_tenant_db_password
from stratum_cli.commands.org_cmd import create_organization, delete_organization, render_bays_compose_yaml
from stratum_cli.commands.status import BASE_CORE_CONTAINERS, classify_org_container_role


class TestCliParserAndCommands(unittest.TestCase):
    """Validates CLI grammar, org/db command workflows, bays rendering, and status discovery."""

    def setUp(self):
        self.parser = build_parser()

    def test_parser_has_core_commands(self):
        subparsers = [action for action in self.parser._actions if action.dest == "command"]
        self.assertTrue(len(subparsers) > 0)
        choices = subparsers[0].choices
        expected_commands = {"org", "db", "route", "doctor", "status", "secret", "backup", "config"}
        for cmd in expected_commands:
            self.assertIn(cmd, choices, f"Missing expected subcommand: {cmd}")

    def test_secret_command_args(self):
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
        args_pos = self.parser.parse_args([
            "route", "add", "sgpt", "web", "stratum-app-sgpt-web:80",
            "--domain", "sandrapuerto.com", "--push-target", "nextcloud-push:7867",
        ])
        self.assertEqual(args_pos.org, "sgpt")
        self.assertEqual(args_pos.service, "web")
        self.assertEqual(args_pos.target_pos, "stratum-app-sgpt-web:80")
        self.assertEqual(args_pos.push_target, "nextcloud-push:7867")

        args_flag = self.parser.parse_args(["route", "add", "sgpt", "web", "--target", "stratum-app-sgpt-web:80", "--domain", "sandrapuerto.com"])
        self.assertEqual(args_flag.target, "stratum-app-sgpt-web:80")
        self.assertIsNone(args_flag.target_pos)

    def test_new_subcommand_parsers(self):
        args_org = self.parser.parse_args(["org", "create", "acme", "--dry-run"])
        self.assertEqual(args_org.org_command, "create")
        self.assertTrue(args_org.dry_run)

        args_drop = self.parser.parse_args(["db", "drop", "acme", "nextcloud", "-e", "postgres", "--dry-run", "--yes"])
        self.assertEqual(args_drop.db_command, "drop")
        self.assertTrue(args_drop.dry_run)
        self.assertTrue(args_drop.yes)

        args_vk = self.parser.parse_args(["db", "create", "acme", "laravel", "-e", "valkey", "--dry-run"])
        self.assertEqual(args_vk.engine, "valkey")
        self.assertTrue(args_vk.dry_run)

        args_rot = self.parser.parse_args(["db", "rotate-password", "acme", "nextcloud", "-e", "valkey", "--password-stdin"])
        self.assertEqual(args_rot.db_command, "rotate-password")
        self.assertEqual(args_rot.engine, "valkey")
        self.assertTrue(args_rot.password_stdin)

    def test_status_org_container_role_classification(self):
        self.assertEqual(classify_org_container_role("stratum-org-acme-nginx"), "Org Boundary (ACME)")
        self.assertEqual(classify_org_container_role("stratum-org-acme-valkey"), "Org Valkey Cache (ACME)")
        self.assertEqual(classify_org_container_role("stratum-org-acme-redis"), "Org Redis Cache (ACME)")

        core_names = {c for _, c in BASE_CORE_CONTAINERS}
        self.assertIn("stratum-gateway-npm", core_names)
        self.assertNotIn("stratum-gateway-cloudflared", core_names)
        self.assertNotIn("stratum-apps-gatekeeper", core_names)

    def test_doctor_command_args(self):
        args_doc = self.parser.parse_args(["doctor", "--live-probes", "--reconcile"])
        self.assertEqual(args_doc.command, "doctor")
        self.assertTrue(args_doc.live_probes)
        self.assertTrue(args_doc.reconcile)

        args_status = self.parser.parse_args(["status"])
        self.assertEqual(args_status.command, "status")

    def test_render_bays_compose_yaml(self):
        empty_yaml = render_bays_compose_yaml([])
        self.assertIn("services:\n  npm: {}", empty_yaml)
        populated = render_bays_compose_yaml(["stratum_beta_ingress", "stratum_acme_ingress"])
        self.assertIn("      - stratum_acme_ingress", populated)
        self.assertIn("      - stratum_beta_ingress", populated)
        self.assertIn("external: true", populated)

    def test_org_create_dry_run_and_real_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp_dir, \
             patch("stratum_cli.commands.org_cmd.is_docker_available", return_value=False):
            target = Path(tmp_dir) / "acme-org"
            buf = io.StringIO()
            with redirect_stdout(buf):
                dry = create_organization("acme", org_dir=str(target), dry_run=True)
            self.assertEqual(dry["status"], "dry_run")
            self.assertFalse(target.exists())

            with redirect_stdout(buf):
                created = create_organization("acme", org_dir=str(target), dry_run=False)
            self.assertEqual(created["status"], "created")
            env_file = target / ".env"
            tun_env_file = target / "tunnel" / ".env"
            self.assertTrue(env_file.is_file())
            self.assertTrue(tun_env_file.is_file())
            env_text = env_file.read_text(encoding="utf-8")
            self.assertIn("STRATUM_CACHE_IMAGE=valkey/valkey", env_text)
            self.assertIn("TENANT_ORG=acme", env_text)
            self.assertIn("NPM_DMZ_IP=10.201.0.10", env_text)
            self.assertIn("VALKEY_HEALTHCHECK_PASSWORD=", env_text)
            self.assertIn("TENANT_INGRESS_NETWORK=stratum_acme_ingress", tun_env_file.read_text(encoding="utf-8"))
            if os.name != "nt":
                self.assertEqual(oct(env_file.stat().st_mode & 0o777), "0o600")
                self.assertEqual(oct(tun_env_file.stat().st_mode & 0o777), "0o600")

            # Re-running preserves existing .env secrets
            with redirect_stdout(buf):
                rerun = create_organization("acme", org_dir=str(target), dry_run=False)
            self.assertEqual(rerun["status"], "exists")
            self.assertEqual(env_file.read_text(encoding="utf-8"), env_text)

            # Template copy copies tunnel/ & nginx.conf.template cleanly
            tpl = Path(tmp_dir) / "tpl"
            (tpl / "nginx" / "conf.d").mkdir(parents=True)
            (tpl / "nginx" / "nginx.conf.template").write_text("http {}\n", encoding="utf-8")
            (tpl / "tunnel").mkdir(parents=True)
            (tpl / "tunnel" / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            (tpl / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            target2 = Path(tmp_dir) / "beta-org"
            with patch("stratum_cli.commands.org_cmd.resolve_org_template_dir", return_value=tpl), \
                 redirect_stdout(io.StringIO()):
                res2 = create_organization("beta", org_dir=str(target2), dry_run=False)
            self.assertEqual(res2["status"], "created")
            self.assertTrue((target2 / "nginx" / "nginx.conf.template").is_file())
            self.assertTrue((target2 / "tunnel" / "docker-compose.yml").is_file())

    def test_org_delete_dry_run_requires_yes_and_blocks_traversal(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "acme-org"
            buf = io.StringIO()
            with redirect_stdout(buf):
                res = delete_organization("acme", org_dir=str(target), dry_run=True)
            self.assertEqual(res["status"], "dry_run")

            err_buf = io.StringIO()
            with redirect_stderr(err_buf), self.assertRaises(SystemExit) as ctx:
                delete_organization("acme", org_dir="../escape", dry_run=True)
            self.assertEqual(ctx.exception.code, 1)

            target.mkdir()
            with patch("sys.stdin.isatty", return_value=False), redirect_stderr(err_buf), self.assertRaises(SystemExit) as ctx2:
                delete_organization("acme", org_dir=str(target), dry_run=False, yes=False)
            self.assertEqual(ctx2.exception.code, 1)

    def test_db_drop_dry_run_and_cli_password_warning(self):
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            drop_tenant_db("acme", "nextcloud", "postgres", dry_run=True)
        self.assertIn("DRY-RUN", out_buf.getvalue())
        self.assertIn("acme_nextcloud", out_buf.getvalue())

        vk_buf = io.StringIO()
        with redirect_stdout(vk_buf):
            create_tenant_db("acme", "laravel", "valkey", dry_run=True)
        self.assertIn("CACHE_USER=acme_laravel", vk_buf.getvalue())
        self.assertIn("CACHE_PREFIX=acme_laravel:", vk_buf.getvalue())

        err_buf = io.StringIO()
        with patch("sys.stdin.isatty", return_value=False), redirect_stderr(err_buf), self.assertRaises(SystemExit) as ctx:
            drop_tenant_db("acme", "nextcloud", "postgres", dry_run=False, yes=False)
        self.assertEqual(ctx.exception.code, 1)

        with redirect_stdout(io.StringIO()), redirect_stderr(err_buf):
            create_tenant_db("acme", "nextcloud", "postgres", password="InlinePassword_123", dry_run=True)
        self.assertIn("--password-stdin", err_buf.getvalue())

        rot_buf = io.StringIO()
        with redirect_stdout(rot_buf):
            rotate_tenant_db_password("acme", "nextcloud", "valkey", dry_run=True)
        self.assertIn("DRY-RUN", rot_buf.getvalue())

        with patch("sys.stdin", io.StringIO("StdinSecret_999\n")), redirect_stdout(io.StringIO()):
            create_tenant_db("acme", "nextcloud", "postgres", password_stdin=True, dry_run=True)


if __name__ == "__main__":
    unittest.main()
