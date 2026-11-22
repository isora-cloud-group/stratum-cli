"""
Unit tests for Stratum CLI Configuration, Slug Validation & Path Discovery Engine.
"""

import tempfile
import unittest
from pathlib import Path

from stratum_cli.core.config import (
    get_config_candidates,
    get_override_core_path,
    is_valid_stratum_root,
    parse_env_file,
    set_override_core_path,
    validate_cache_image,
    validate_cidr,
    validate_slug,
    validate_tenant_identifier,
    validate_unique_org_port,
    validate_unique_org_upstream,
)
from stratum_cli.core.exceptions import ConfigurationError, TenantValidationError


class TestConfigEngine(unittest.TestCase):
    """Validates configuration resolution, slug regex, and root discovery."""

    def setUp(self):
        self.original_override = get_override_core_path()

    def tearDown(self):
        set_override_core_path(self.original_override)

    def test_override_core_path(self):
        """Validates setting and clearing runtime core path overrides."""
        dummy_path = Path("/tmp/dummy_stratum")
        set_override_core_path(dummy_path)
        self.assertEqual(get_override_core_path(), dummy_path.resolve())

        set_override_core_path(None)
        self.assertIsNone(get_override_core_path())

    def test_is_valid_stratum_root_detection(self):
        """Validates structural validation of Stratum-Core repositories."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            self.assertFalse(is_valid_stratum_root(root))

            dmz_dir = root / "dmz"
            dmz_dir.mkdir()
            (dmz_dir / "docker-compose.yml").write_text("# dmz", encoding="utf-8")
            self.assertFalse(is_valid_stratum_root(root))

            db_dir = root / "database"
            db_dir.mkdir()
            (db_dir / "docker-compose.yml").write_text("# db", encoding="utf-8")
            self.assertTrue(is_valid_stratum_root(root))

    def test_config_candidates_list(self):
        """Ensures standard configuration search paths are populated."""
        candidates = get_config_candidates()
        self.assertIsInstance(candidates, list)
        self.assertGreaterEqual(len(candidates), 1)

    def test_canonical_slug_regex(self):
        """Validates unified ^[a-z][a-z0-9-]{0,31}$ slug enforcement."""
        self.assertEqual(validate_slug("acme", "organization"), "acme")
        self.assertEqual(validate_slug("Isora-Cloud1", "organization"), "isora-cloud1")
        self.assertEqual(validate_slug("a" * 32, "project"), "a" * 32)

        for bad in ("", "123org", "_leading", "has_underscore", "../etc", "a" * 33, "admin", "postgres"):
            with self.assertRaises(TenantValidationError):
                validate_slug(bad, "organization")

    def test_validate_tenant_identifier_length_and_format(self):
        """Validates [org]_[service] standardization and 63-char PostgreSQL/MongoDB limit."""
        self.assertEqual(validate_tenant_identifier("acme", "nextcloud"), "acme_nextcloud")
        self.assertEqual(validate_tenant_identifier("my-org", "my-app"), "my_org_my_app")
        self.assertEqual(len(validate_tenant_identifier("a" * 31, "b" * 31)), 63)

        with self.assertRaises(TenantValidationError):
            validate_tenant_identifier("a" * 32, "b" * 32)

    def test_unique_org_upstream_and_port_allowlist(self):
        """Validates ^app-[a-z0-9][a-z0-9-]{0,48}$ and allowed application ports."""
        self.assertEqual(validate_unique_org_upstream("app-nextcloud"), "app-nextcloud")
        self.assertEqual(validate_unique_org_upstream("app-nextcloud-push"), "app-nextcloud-push")

        for bad_upstream in ("npm", "cloudflared", "stratum-database-core", "app_bad", "app-", "app-" + "a" * 50):
            with self.assertRaises(TenantValidationError):
                validate_unique_org_upstream(bad_upstream)

        for ok_port in (80, 3000, 7867, 8000, 8080):
            self.assertEqual(validate_unique_org_port(ok_port), ok_port)

        for bad_port in (22, 81, 443, 5432, 6379, 27017, "abc"):
            with self.assertRaises(TenantValidationError):
                validate_unique_org_port(bad_port)

    def test_validate_cache_image_valkey(self):
        """Ensures Valkey pinned images pass and Redis / :latest are rejected."""
        self.assertEqual(validate_cache_image("valkey/valkey", "8.1-alpine"), ("valkey/valkey", "8.1-alpine"))
        self.assertEqual(validate_cache_image("valkey/valkey:8.1-alpine"), ("valkey/valkey", "8.1-alpine"))

        with self.assertRaises(ConfigurationError):
            validate_cache_image("redis:latest")
        with self.assertRaises(ConfigurationError):
            validate_cache_image("redis:7.2-alpine")
        with self.assertRaises(ConfigurationError):
            validate_cache_image("valkey/valkey:latest")

    def test_validate_cidr_and_parse_env_file(self):
        self.assertEqual(validate_cidr("172.31.10.0/28"), "172.31.10.0/28")
        with self.assertRaises(TenantValidationError):
            validate_cidr("not-a-cidr")

        with tempfile.TemporaryDirectory() as tmp_dir:
            env_path = Path(tmp_dir) / ".env"
            env_path.write_text(
                '# comment\n'
                'TENANT_ORG=acme  # inline comment\n'
                'QUOTED="hello#world"\n'
                "SINGLE='abc'\n",
                encoding="utf-8",
            )
            parsed = parse_env_file(env_path)
            self.assertEqual(parsed["TENANT_ORG"], "acme")
            self.assertEqual(parsed["QUOTED"], "hello#world")
            self.assertEqual(parsed["SINGLE"], "abc")


if __name__ == "__main__":
    unittest.main()
