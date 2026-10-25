"""
Unit tests for Stratum CLI Database Engines and Registry.
"""

import unittest
from stratum_cli.engines import get_engine, list_registered_engines
from stratum_cli.core.exceptions import ProvisioningError


class TestEngines(unittest.TestCase):
    """Validates engine registration and defense checks."""

    def test_list_available_engines(self):
        engines = list_registered_engines()
        self.assertIn("mongo", engines)
        self.assertIn("postgres", engines)

    def test_get_engine_success(self):
        mongo = get_engine("mongo")
        self.assertEqual(mongo.target_container, "stratum-database-mongodb")

        pg = get_engine("postgres")
        self.assertEqual(pg.target_container, "stratum-database-postgres")

    def test_get_engine_unknown_raises(self):
        with self.assertRaises(ValueError):
            get_engine("non_existent_engine_foo")

    def test_postgres_null_byte_password_rejection(self):
        pg = get_engine("postgres")
        with self.assertRaises(ProvisioningError) as ctx:
            pg.provision(org="testorg", service="app", password="bad\x00password")
        self.assertIn("Null bytes", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
