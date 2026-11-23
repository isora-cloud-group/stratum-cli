"""
Unit tests for Stratum CLI Configuration, Slug Validation & Path Discovery Engine.
"""

import tempfile
import unittest
from pathlib import Path

from stratum_cli.core.config import (
    get_config_candidates,
    get_override_core_path,
    is_valid_org_dir,
    is_valid_stratum_root,
    parse_env_file,
    set_override_core_path,
    validate_cache_image,
    validate_cidr,
    validate_slug,
    validate_tenant_identifier,
)
from stratum_cli.core.exceptions import ConfigurationError, TenantValidationError


class TestConfigEngine(unittest.TestCase):
    """Validates configuration resolution, slug regex, and root discovery."""

    def setUp(self):
        self.original_override = get_override_core_path()

    def tearDown(self):
        set_override_core_path(self.original_override)

    def test_override_core_path(self):
        dummy_path = Path("/tmp/dummy_stratum")
        set_override_core_path(dummy_path)
        self.assertEqual(get_override_core_path(), dummy_path.resolve())

        set_override_core_path(None)
        self.assertIsNone(get_override_core_path())

    def test_is_valid_stratum_root_detection(self):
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

    def test_is_valid_org_dir_supports_template_and_tunnel(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            org = Path(tmp_dir)
            self.assertFalse(is_valid_org_dir(org))
            (org / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            (org / "tunnel").mkdir()
            (org / "tunnel" / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            self.assertTrue(is_valid_org_dir(org))

    def test_config_candidates_list(self):
        candidates = get_config_candidates()
        self.assertIsInstance(candidates, list)
        self.assertGreaterEqual(len(candidates), 1)

    def test_canonical_slug_regex(self):
        self.assertEqual(validate_slug("acme", "organization"), "acme")
        self.assertEqual(validate_slug("Isora-Cloud1", "organization"), "isora-cloud1")
        self.assertEqual(validate_slug("a" * 32, "project"), "a" * 32)

        for bad in ("", "123org", "_leading", "has_underscore", "../etc", "a" * 33, "admin", "postgres"):
            with self.assertRaises(TenantValidationError):
                validate_slug(bad, "organization")

    def test_validate_tenant_identifier_length_and_format(self):
        self.assertEqual(validate_tenant_identifier("acme", "nextcloud"), "acme_nextcloud")
        self.assertEqual(validate_tenant_identifier("my-org", "my-app"), "my_org_my_app")
        self.assertEqual(len(validate_tenant_identifier("a" * 31, "b" * 31)), 63)

        with self.assertRaises(TenantValidationError):
            validate_tenant_identifier("a" * 32, "b" * 32)

    def test_validate_cache_image_valkey(self):
        self.assertEqual(validate_cache_image("valkey/valkey", "8.1-alpine"), ("valkey/valkey", "8.1-alpine"))
        self.assertEqual(validate_cache_image("valkey/valkey:8.1-alpine"), ("valkey/valkey", "8.1-alpine"))

        with self.assertRaises(ConfigurationError):
            validate_cache_image("redis:latest")
        with self.assertRaises(ConfigurationError):
            validate_cache_image("redis:7.2-alpine")
        with self.assertRaises(ConfigurationError):
            validate_cache_image("valkey/valkey:latest")

    def test_validate_cidr_and_parse_env_file(self):
        self.assertEqual(validate_cidr("10.201.0.0/26"), "10.201.0.0/26")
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
