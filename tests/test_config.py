"""
Unit tests for Stratum CLI Configuration & Path Discovery Engine.
"""

import tempfile
import unittest
from pathlib import Path
from stratum_cli.core.config import (
    get_config_candidates,
    get_override_core_path,
    is_valid_stratum_root,
    set_override_core_path,
)


class TestConfigEngine(unittest.TestCase):
    """Validates configuration resolution and root discovery."""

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

            # Initially empty directory -> invalid
            self.assertFalse(is_valid_stratum_root(root))

            # Create dmz compose only -> still invalid
            dmz_dir = root / "dmz"
            dmz_dir.mkdir()
            (dmz_dir / "docker-compose.yml").write_text("# dmz", encoding="utf-8")
            self.assertFalse(is_valid_stratum_root(root))

            # Create database compose -> now valid
            db_dir = root / "database"
            db_dir.mkdir()
            (db_dir / "docker-compose.yml").write_text("# db", encoding="utf-8")
            self.assertTrue(is_valid_stratum_root(root))

    def test_config_candidates_list(self):
        """Ensures standard configuration search paths are populated."""
        candidates = get_config_candidates()
        self.assertIsInstance(candidates, list)
        self.assertGreaterEqual(len(candidates), 1)


if __name__ == "__main__":
    unittest.main()
