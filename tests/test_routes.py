"""
Unit tests for Stratum CLI Ingress Route Controller, /push Subroute & Unique-Org Helper.
"""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from stratum_cli.commands.route_cmd import (
    _generate_nginx_vhost_config,
    _get_nginx_container_name,
    _test_and_reload_nginx,
    add_route,
    unique_org_route,
)
from stratum_cli.core.config import validate_domain, validate_target
from stratum_cli.core.exceptions import TenantValidationError


class TestRouteController(unittest.TestCase):
    """Validates Nginx reverse proxy configuration generation, rollback, and unique-org helper."""

    def test_get_nginx_container_name(self):
        self.assertEqual(_get_nginx_container_name("acme"), "stratum-org-acme-nginx")
        self.assertEqual(_get_nginx_container_name("ICG"), "stratum-org-icg-nginx")
        self.assertEqual(_get_nginx_container_name("sgpt_corp"), "stratum-org-sgpt_corp-nginx")

    def test_validate_domain(self):
        self.assertEqual(validate_domain("app.example.com"), "app.example.com")
        self.assertEqual(validate_domain("latex.icg.com.co"), "latex.icg.com.co")
        self.assertEqual(validate_domain("dev.local"), "dev.local")

        with self.assertRaises(TenantValidationError):
            validate_domain("invalid domain with spaces")
        with self.assertRaises(TenantValidationError):
            validate_domain("http://has-schema.com")
        with self.assertRaises(TenantValidationError):
            validate_domain("-invalid-leading-dash.com")

    def test_validate_target(self):
        self.assertEqual(validate_target("overleaf:80"), "overleaf:80")
        self.assertEqual(validate_target("127.0.0.1:8080"), "127.0.0.1:8080")
        self.assertEqual(validate_target("laravel-app:8000"), "laravel-app:8000")

        with self.assertRaises(TenantValidationError):
            validate_target("invalid target with spaces:80")
        with self.assertRaises(TenantValidationError):
            validate_target("overleaf:port_not_digits")
        with self.assertRaises(TenantValidationError):
            validate_target("overleaf:99999")
        with self.assertRaises(TenantValidationError):
            validate_target("169.254.169.254:80")
        with self.assertRaises(TenantValidationError):
            validate_target("stratum-database-core:5432")

    def test_generate_nginx_vhost_config_with_push_and_ingress_subnet(self):
        vhost = _generate_nginx_vhost_config(
            org="acme",
            service="nextcloud",
            domain="cloud.acme.com",
            target="nextcloud:80",
            websocket=True,
            max_body="250M",
            push_target="nextcloud-push:7867",
            ingress_subnet="172.31.1.0/28",
        )
        self.assertIn("server_name cloud.acme.com;", vhost)
        self.assertIn("client_max_body_size 250M;", vhost)
        self.assertIn('set $upstream_nextcloud "nextcloud:80";', vhost)
        self.assertIn('set $upstream_nextcloud_push "nextcloud-push:7867";', vhost)
        self.assertIn("location /push", vhost)
        self.assertIn("proxy_pass http://$upstream_nextcloud_push;", vhost)
        self.assertIn("allow 172.31.1.0/28;", vhost)
        self.assertIn("deny all;", vhost)

    @patch("stratum_cli.commands.route_cmd._test_and_reload_nginx", return_value=(False, "nginx: [emerg] invalid directive"))
    def test_add_route_atomic_rollback_on_nginx_error(self, _mock_reload):
        with tempfile.TemporaryDirectory() as tmp_dir:
            org_dir = Path(tmp_dir)
            conf_d = org_dir / "nginx" / "conf.d"
            conf_d.mkdir(parents=True)
            (org_dir / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            conf_file = conf_d / "nextcloud.conf"
            conf_file.write_text("# original config\n", encoding="utf-8")

            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                add_route(
                    org="acme",
                    service="nextcloud",
                    domain="cloud.acme.com",
                    target="nextcloud:80",
                    push_target="nextcloud-push:7867",
                    org_dir=str(org_dir),
                    no_reload=False,
                    interactive=False,
                )
            self.assertEqual(ctx.exception.code, 1)
            self.assertEqual(conf_file.read_text(encoding="utf-8"), "# original config\n")

    def test_unique_org_route_snippet_and_check(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = unique_org_route("nextcloud", port=80, domain="cloud.acme.com", check=False)
        output = buf.getvalue()
        self.assertEqual(res["upstream"], "app-nextcloud")
        self.assertIn('proxy_set_header X-Stratum-Upstream "app-nextcloud";', output)
        self.assertIn('proxy_set_header X-Stratum-Port "80";', output)

        # Forbidden port rejected
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            unique_org_route("nextcloud", port=5432)
        self.assertEqual(ctx.exception.code, 1)

        # --check finds alias on stratum_applications
        net_json = json.dumps([{"Name": "stratum_applications", "Containers": {"cid1": {"Name": "stratum-app-nextcloud"}}}])
        cont_json = json.dumps([{"NetworkSettings": {"Networks": {"stratum_applications": {"Aliases": ["app-nextcloud"]}}}}])
        with patch("stratum_cli.commands.route_cmd.is_docker_available", return_value=True), \
             patch("stratum_cli.commands.route_cmd.subprocess.run") as mock_run:
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout=net_json, stderr=""),
                MagicMock(returncode=0, stdout=cont_json, stderr=""),
            ]
            with redirect_stdout(io.StringIO()):
                checked = unique_org_route("nextcloud", port=80, check=True)
            self.assertEqual(checked["alias_status"], "verified")

    def test_nginx_test_and_reload_prefers_tmp_config(self):
        with patch("stratum_cli.commands.route_cmd.is_container_running", return_value=True), \
             patch("stratum_cli.commands.route_cmd.exec_in_container", side_effect=[(0, "", ""), (0, "", "")]) as mock_exec:
            ok, msg = _test_and_reload_nginx("stratum-org-acme-nginx")
        self.assertTrue(ok)
        self.assertEqual(msg, "reloaded")
        self.assertEqual(mock_exec.call_count, 2)
        self.assertIn("/tmp/nginx.conf", mock_exec.call_args_list[0].args[1][2])
        self.assertIn("-t", mock_exec.call_args_list[0].args[1][2])
        self.assertIn("-s reload", mock_exec.call_args_list[1].args[1][2])


if __name__ == "__main__":
    unittest.main()
