"""
Unit tests for Stratum CLI Ingress Route Controller & `/push` Subroute.
"""

import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from stratum_cli.commands.route_cmd import (
    _generate_nginx_vhost_config,
    _get_nginx_container_name,
    _test_and_reload_nginx,
    add_route,
)
from stratum_cli.core.config import validate_domain, validate_target
from stratum_cli.core.exceptions import TenantValidationError


class TestRouteController(unittest.TestCase):
    """Validates Nginx vhost generation, `/tmp/stratum_http_listen.conf`, and atomic rollback."""

    def test_get_nginx_container_name(self):
        self.assertEqual(_get_nginx_container_name("acme"), "stratum-org-acme-nginx")
        self.assertEqual(_get_nginx_container_name("ICG"), "stratum-org-icg-nginx")

    def test_validate_domain(self):
        self.assertEqual(validate_domain("app.example.com"), "app.example.com")
        self.assertEqual(validate_domain("latex.icg.com.co"), "latex.icg.com.co")

        with self.assertRaises(TenantValidationError):
            validate_domain("invalid domain with spaces")
        with self.assertRaises(TenantValidationError):
            validate_domain("http://has-schema.com")

    def test_validate_target(self):
        self.assertEqual(validate_target("overleaf:80"), "overleaf:80")
        self.assertEqual(validate_target("laravel-app:8000"), "laravel-app:8000")

        with self.assertRaises(TenantValidationError):
            validate_target("invalid target with spaces:80")
        with self.assertRaises(TenantValidationError):
            validate_target("overleaf:99999")
        with self.assertRaises(TenantValidationError):
            validate_target("169.254.169.254:80")
        with self.assertRaises(TenantValidationError):
            validate_target("stratum-database-core:5432")

    def test_generate_nginx_vhost_config_uses_router_listen_include(self):
        vhost = _generate_nginx_vhost_config(
            org="acme",
            service="nextcloud",
            domain="cloud.acme.com",
            target="nextcloud:80",
            websocket=True,
            max_body="250M",
            push_target="nextcloud-push:7867",
        )
        self.assertIn("include /tmp/stratum_http_listen.conf;", vhost)
        self.assertNotIn("listen 80;", vhost)
        self.assertIn("server_name cloud.acme.com;", vhost)
        self.assertIn("client_max_body_size 250M;", vhost)
        self.assertIn('set $upstream_nextcloud "nextcloud:80";', vhost)
        self.assertIn('set $upstream_nextcloud_push "nextcloud-push:7867";', vhost)
        self.assertIn("location /push", vhost)
        self.assertIn("proxy_pass http://$upstream_nextcloud_push;", vhost)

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
