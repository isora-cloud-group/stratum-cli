"""
Unit tests for Stratum CLI Internationalization (i18n) Engine.
"""

import unittest
from stratum_cli.core.i18n import get_language, set_language, t


class TestI18nEngine(unittest.TestCase):
    """Validates language switching and string translation."""

    def setUp(self):
        self.original_lang = get_language()

    def tearDown(self):
        set_language(self.original_lang)

    def test_english_translation(self):
        set_language("en")
        self.assertEqual(get_language(), "en")
        desc = t("cli_desc")
        self.assertIn("Stratum CLI", desc)
        self.assertIn("Autonomous", desc)

    def test_spanish_translation(self):
        set_language("es")
        self.assertEqual(get_language(), "es")
        desc = t("cli_desc")
        self.assertIn("Stratum CLI", desc)
        self.assertIn("Orquestador", desc)

    def test_variable_interpolation(self):
        set_language("en")
        msg = t("doc_bk_dir_ok", path="/opt/backups")
        self.assertIn("/opt/backups", msg)

    def test_unknown_key_fallback(self):
        res = t("non_existent_key_xyz_123")
        self.assertEqual(res, "non_existent_key_xyz_123")


if __name__ == "__main__":
    unittest.main()
