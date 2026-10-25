"""
Unit tests for Stratum CLI Ingress Route Controller & VHost Generator.
"""

import unittest
from stratum_cli.commands.route_cmd import (
    _generate_nginx_vhost_config,
    _get_nginx_container_name,
)
from stratum_cli.core.config import validate_domain, validate_target
from stratum_cli.core.exceptions import TenantValidationError


class TestRouteController(unittest.TestCase):
    """Validates Nginx reverse proxy configuration generation and validations."""

    def test_get_nginx_container_name(self):
        self.assertEqual(_get_nginx_container_name("acme"), "stratum-org-acme-nginx")
        self.assertEqual(_get_nginx_container_name("ICG"), "stratum-org-icg-nginx")
        self.assertEqual(_get_nginx_container_name("sgpt_corp"), "stratum-org-sgpt_corp-nginx")

    def test_validate_domain(self):
        # Valid domains
        self.assertEqual(validate_domain("app.example.com"), "app.example.com")
        self.assertEqual(validate_domain("latex.icg.com.co"), "latex.icg.com.co")
        self.assertEqual(validate_domain("dev.local"), "dev.local")

        # Invalid domains
        with self.assertRaises(TenantValidationError):
            validate_domain("invalid domain with spaces")
        with self.assertRaises(TenantValidationError):
            validate_domain("http://has-schema.com")
        with self.assertRaises(TenantValidationError):
            validate_domain("-invalid-leading-dash.com")

    def test_validate_target(self):
        # Valid targets
        self.assertEqual(validate_target("overleaf:80"), "overleaf:80")
        self.assertEqual(validate_target("127.0.0.1:8080"), "127.0.0.1:8080")
        self.assertEqual(validate_target("laravel-app:8000"), "laravel-app:8000")

        # Invalid targets
        with self.assertRaises(TenantValidationError):
            validate_target("invalid target with spaces:80")
        with self.assertRaises(TenantValidationError):
            validate_target("overleaf:port_not_digits")
        with self.assertRaises(TenantValidationError):
            validate_target("overleaf:99999")  # Port > 65535

    def test_generate_nginx_vhost_config(self):
        vhost = _generate_nginx_vhost_config(
            org="acme",
            service="overleaf",
            domain="latex.acme.com",
            target="overleaf:80",
            websocket=True,
            max_body="250M",
        )
        self.assertIn("server_name latex.acme.com;", vhost)
        self.assertIn("client_max_body_size 250M;", vhost)
        self.assertIn('set $upstream_overleaf "overleaf:80";', vhost)
        self.assertIn("proxy_pass http://$upstream_overleaf;", vhost)
        self.assertIn("proxy_set_header Upgrade $http_upgrade;", vhost)
        self.assertIn("proxy_read_timeout 3600s;", vhost)


if __name__ == "__main__":
    unittest.main()
