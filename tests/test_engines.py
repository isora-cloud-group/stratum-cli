"""
Unit tests for Stratum CLI Docker Executor, Database Engines, Roles & Idempotency.
"""

import json
import subprocess
import unittest
from unittest.mock import MagicMock, patch

from stratum_cli.core.docker import exec_in_container
from stratum_cli.core.exceptions import DockerExecutionError, ProvisioningError
from stratum_cli.engines import get_engine, list_registered_engines


class TestDockerExec(unittest.TestCase):
    """Validates stdin streaming and secret-safe env passing in exec_in_container."""

    @patch("stratum_cli.core.docker.subprocess.run")
    def test_exec_without_stdin_backward_compat(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        code, out, err = exec_in_container("my-cont", ["echo", "hi"])
        self.assertEqual((code, out, err), (0, "ok", ""))
        args, kwargs = mock_run.call_args
        self.assertEqual(args[0], ["docker", "exec", "my-cont", "echo", "hi"])
        self.assertNotIn("-i", args[0])
        self.assertIsNone(kwargs["input"])

    @patch("stratum_cli.core.docker.subprocess.run")
    def test_exec_with_stdin_and_env_hides_secrets_from_argv(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="done", stderr="")
        code, out, _ = exec_in_container(
            "stratum-database-postgres",
            ["psql", "-U", "stratum_admin"],
            env={"PGPASSWORD": "TopSecretPassword123"},
            stdin_data="SELECT 1;\n",
        )
        self.assertEqual(code, 0)
        args, kwargs = mock_run.call_args
        cmd_list = args[0]
        self.assertIn("-i", cmd_list)
        self.assertIn("-e", cmd_list)
        self.assertIn("PGPASSWORD", cmd_list)
        self.assertFalse(any("TopSecretPassword123" in tok for tok in cmd_list))
        self.assertEqual(kwargs["input"], "SELECT 1;\n")
        self.assertEqual(kwargs["env"]["PGPASSWORD"], "TopSecretPassword123")

    @patch("stratum_cli.core.docker.subprocess.run")
    def test_docker_execution_error_redacts_secrets(self, mock_run):
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="boom")
        with self.assertRaises(DockerExecutionError) as ctx:
            exec_in_container(
                "c",
                ["tool", "-p", "MySecretPass"],
                raise_on_error=True,
            )
        self.assertNotIn("MySecretPass", str(ctx.exception))


class TestEngines(unittest.TestCase):
    """Validates engine registration, per-service roles, SCRAM, idempotency, drop & rotate."""

    def test_list_available_engines(self):
        engines = list_registered_engines()
        self.assertIn("mongo", engines)
        self.assertIn("postgres", engines)
        self.assertIn("valkey", engines)

    def test_get_engine_success(self):
        mongo = get_engine("mongo")
        self.assertEqual(mongo.target_container, "stratum-database-mongodb")
        pg = get_engine("postgres")
        self.assertEqual(pg.target_container, "stratum-database-postgres")
        vk = get_engine("valkey")
        self.assertEqual(vk.engine_name, "Valkey 8.1 ACL Cache")

    def test_get_engine_unknown_raises(self):
        with self.assertRaises(ValueError):
            get_engine("non_existent_engine_foo")

    def test_postgres_null_byte_password_rejection(self):
        pg = get_engine("postgres")
        with self.assertRaises(ProvisioningError) as ctx:
            pg.provision(org="testorg", service="app", password="bad\x00password")
        self.assertIn("Null bytes", str(ctx.exception))

    @patch("stratum_cli.engines.postgres.get_database_env", return_value={"POSTGRES_USER": "stratum_admin", "POSTGRES_DB": "stratum_db", "POSTGRES_PASSWORD": "adm"})
    @patch("stratum_cli.engines.postgres.is_container_running", return_value=True)
    @patch("stratum_cli.engines.postgres.exec_in_container")
    def test_postgres_provision_dedicated_role_scram_revoke_and_stdin(self, mock_exec, _mock_run, _mock_env):
        # Calls: 1. SHOW password_encryption, 2. probe exists (f|f), 3. create role, 4. create db, 5. db grants, 6. schema grants
        mock_exec.side_effect = [
            (0, "scram-sha-256\n", ""),
            (0, "f|f\n", ""),
            (0, "CREATE ROLE\n", ""),
            (0, "CREATE DATABASE\n", ""),
            (0, "GRANT\n", ""),
            (0, "GRANT\n", ""),
        ]
        pg = get_engine("postgres")
        res = pg.provision(org="acme", service="nextcloud", password="x'$$; DROP TABLE users; --")

        self.assertEqual(res.status, "created")
        self.assertEqual(res.database_name, "acme_nextcloud")
        self.assertEqual(res.username, "acme_nextcloud")

        all_sql = "\n".join(call.kwargs["stdin_data"] for call in mock_exec.call_args_list)
        all_cmds = [call.args[1] for call in mock_exec.call_args_list]

        # Must NOT expose -c or password in CLI args
        for cmd in all_cmds:
            self.assertNotIn("-c", cmd)
            self.assertIn("ON_ERROR_STOP=1", cmd)
            self.assertFalse(any("DROP TABLE" in arg for arg in cmd))

        # Must pass PGPASSWORD via env, not CLI
        for call in mock_exec.call_args_list:
            self.assertEqual(call.kwargs["env"], {"PGPASSWORD": "adm"})

        # Must NOT use DO $$ block, must escape single quotes, and enforce PUBLIC revocations
        self.assertNotIn("DO $$", all_sql)
        self.assertIn("x''$$; DROP TABLE users; --", all_sql)
        self.assertIn('CREATE ROLE "acme_nextcloud" WITH LOGIN PASSWORD', all_sql)
        self.assertIn('REVOKE ALL ON DATABASE "acme_nextcloud" FROM PUBLIC;', all_sql)
        self.assertIn("REVOKE ALL ON SCHEMA public FROM PUBLIC;", all_sql)
        self.assertIn("REVOKE CREATE ON SCHEMA public FROM PUBLIC;", all_sql)
        self.assertIn('GRANT ALL ON SCHEMA public TO "acme_nextcloud";', all_sql)

    @patch("stratum_cli.engines.postgres.get_database_env", return_value={"POSTGRES_USER": "stratum_admin", "POSTGRES_DB": "stratum_db", "POSTGRES_PASSWORD": "adm"})
    @patch("stratum_cli.engines.postgres.is_container_running", return_value=True)
    @patch("stratum_cli.engines.postgres.exec_in_container")
    def test_postgres_rejects_weak_password_encryption(self, mock_exec, _mock_run, _mock_env):
        mock_exec.return_value = (0, "md5\n", "")
        pg = get_engine("postgres")
        with self.assertRaises(ProvisioningError) as ctx:
            pg.provision(org="acme", service="nextcloud")
        self.assertIn("scram-sha-256", str(ctx.exception))

    @patch("stratum_cli.engines.postgres.get_database_env", return_value={"POSTGRES_USER": "stratum_admin", "POSTGRES_DB": "stratum_db", "POSTGRES_PASSWORD": "adm"})
    @patch("stratum_cli.engines.postgres.is_container_running", return_value=True)
    @patch("stratum_cli.engines.postgres.exec_in_container")
    def test_postgres_idempotent_no_silent_rotation(self, mock_exec, _mock_run, _mock_env):
        # Role & DB already exist (t|t) and rotate_password=False
        mock_exec.side_effect = [
            (0, "scram-sha-256\n", ""),
            (0, "t|t\n", ""),
            (0, "GRANT\n", ""),
            (0, "GRANT\n", ""),
        ]
        pg = get_engine("postgres")
        res = pg.provision(org="acme", service="nextcloud", rotate_password=False)
        self.assertEqual(res.status, "already_exists")
        self.assertEqual(res.password, "")
        all_sql = "\n".join(call.kwargs["stdin_data"] for call in mock_exec.call_args_list)
        self.assertNotIn("ALTER ROLE", all_sql)
        self.assertNotIn("CREATE ROLE", all_sql)

    @patch("stratum_cli.engines.postgres.get_database_env", return_value={"POSTGRES_USER": "stratum_admin", "POSTGRES_DB": "stratum_db", "POSTGRES_PASSWORD": "adm"})
    @patch("stratum_cli.engines.postgres.is_container_running", return_value=True)
    @patch("stratum_cli.engines.postgres.exec_in_container")
    def test_postgres_rotate_password_explicit(self, mock_exec, _mock_run, _mock_env):
        mock_exec.side_effect = [
            (0, "scram-sha-256\n", ""),
            (0, "t|t\n", ""),
            (0, "ALTER ROLE\n", ""),
            (0, "GRANT\n", ""),
            (0, "GRANT\n", ""),
        ]
        pg = get_engine("postgres")
        res = pg.provision(org="acme", service="nextcloud", password="NewPassword_123", rotate_password=True)
        self.assertEqual(res.status, "rotated")
        self.assertEqual(res.password, "NewPassword_123")
        all_sql = "\n".join(call.kwargs["stdin_data"] for call in mock_exec.call_args_list)
        self.assertIn('ALTER ROLE "acme_nextcloud" WITH LOGIN PASSWORD', all_sql)

    @patch("stratum_cli.engines.postgres.get_database_env", return_value={"POSTGRES_USER": "stratum_admin", "POSTGRES_DB": "stratum_db", "POSTGRES_PASSWORD": "adm"})
    @patch("stratum_cli.engines.postgres.is_container_running", return_value=True)
    @patch("stratum_cli.engines.postgres.exec_in_container")
    def test_postgres_drop_and_rotate_methods(self, mock_exec, _mock_run, _mock_env):
        pg = get_engine("postgres")
        dry_drop = pg.drop("acme", "nextcloud", dry_run=True)
        self.assertEqual(dry_drop["status"], "dry_run")
        self.assertEqual(dry_drop["database"], "acme_nextcloud")

        mock_exec.return_value = (0, "DROP DATABASE\nDROP ROLE\n", "")
        dropped = pg.drop("acme", "nextcloud", dry_run=False)
        self.assertEqual(dropped["status"], "dropped")
        self.assertIn('DROP DATABASE IF EXISTS "acme_nextcloud";', mock_exec.call_args.kwargs["stdin_data"])
        self.assertIn('DROP ROLE IF EXISTS "acme_nextcloud";', mock_exec.call_args.kwargs["stdin_data"])

        mock_exec.side_effect = [
            (0, "scram-sha-256\n", ""),
            (0, "t\n", ""),
            (0, "ALTER ROLE\n", ""),
        ]
        rotated = pg.rotate_password("acme", "nextcloud", password="RotatedPg_999")
        self.assertEqual(rotated.status, "rotated")
        self.assertEqual(rotated.password, "RotatedPg_999")

    @patch("stratum_cli.engines.mongo.get_database_env", return_value={"MONGO_ROOT_USERNAME": "stratum_admin", "MONGO_ROOT_PASSWORD": "mroot"})
    @patch("stratum_cli.engines.mongo.is_container_running", return_value=True)
    @patch("stratum_cli.engines.mongo.exec_in_container")
    def test_mongo_provision_least_privilege_stdin_and_idempotency(self, mock_exec, _mock_run, _mock_env):
        mock_exec.return_value = (0, "STRATUM_STATUS:CREATED\n", "")
        mongo = get_engine("mongo")
        res = mongo.provision(org="acme", service="overleaf", password="MongoTenantPass_1")

        self.assertEqual(res.status, "created")
        self.assertEqual(res.username, "acme_overleaf")
        self.assertEqual(res.database_name, "acme_overleaf")

        cmd = mock_exec.call_args.args[1]
        env = mock_exec.call_args.kwargs["env"]
        stdin_js = mock_exec.call_args.kwargs["stdin_data"]

        self.assertEqual(cmd, ["mongosh", "--quiet", "--file", "/dev/stdin"])
        self.assertNotIn("-u", cmd)
        self.assertNotIn("-p", cmd)
        self.assertEqual(env["MONGO_ADMIN_USER"], "stratum_admin")
        self.assertEqual(env["MONGO_ADMIN_PASS"], "mroot")
        self.assertEqual(env["MONGO_TENANT_PASS"], "MongoTenantPass_1")
        self.assertIn('db.getSiblingDB("admin").auth(adminUser, adminPass)', stdin_js)
        self.assertIn("process.env.MONGO_ADMIN_USER", stdin_js)
        self.assertIn("process.env.MONGO_ADMIN_PASS", stdin_js)
        self.assertIn('"readWrite"', stdin_js)
        self.assertNotIn('"dbAdmin"', stdin_js)

        # Idempotent existing user without rotate_password
        mock_exec.return_value = (0, "STRATUM_STATUS:EXISTS\n", "")
        res2 = mongo.provision(org="acme", service="overleaf", rotate_password=False)
        self.assertEqual(res2.status, "already_exists")
        self.assertEqual(res2.password, "")

        # With with_db_admin=True
        mock_exec.return_value = (0, "STRATUM_STATUS:CREATED\n", "")
        mongo.provision(org="acme", service="overleaf", with_db_admin=True)
        self.assertIn('"dbAdmin"', mock_exec.call_args.kwargs["stdin_data"])

    @patch("stratum_cli.engines.mongo.get_database_env", return_value={"MONGO_ROOT_USERNAME": "stratum_admin", "MONGO_ROOT_PASSWORD": "mroot"})
    @patch("stratum_cli.engines.mongo.is_container_running", return_value=True)
    @patch("stratum_cli.engines.mongo.exec_in_container")
    def test_mongo_drop_and_rotate_password(self, mock_exec, _mock_run, _mock_env):
        mongo = get_engine("mongo")
        self.assertEqual(mongo.drop("acme", "overleaf", dry_run=True)["status"], "dry_run")

        mock_exec.return_value = (0, "STRATUM_STATUS:DROPPED\n", "")
        dropped = mongo.drop("acme", "overleaf", dry_run=False)
        self.assertEqual(dropped["status"], "dropped")
        self.assertIn("tdb.dropUser", mock_exec.call_args.kwargs["stdin_data"])
        self.assertIn("tdb.dropDatabase", mock_exec.call_args.kwargs["stdin_data"])

        mock_exec.return_value = (0, "STRATUM_STATUS:ROTATED\n", "")
        rotated = mongo.rotate_password("acme", "overleaf", password="NewMongo_123")
        self.assertEqual(rotated.status, "rotated")
        self.assertEqual(rotated.password, "NewMongo_123")
        self.assertIn("tdb.changeUserPassword", mock_exec.call_args.kwargs["stdin_data"])

    @patch("stratum_cli.engines.valkey.ValkeyEngine.resolve_org_valkey_container", return_value="stratum-org-acme-valkey")
    @patch("stratum_cli.engines.valkey.is_container_running", return_value=True)
    @patch("stratum_cli.engines.valkey.exec_in_container")
    def test_valkey_provision_idempotent_rotate_and_drop(self, mock_exec, _mock_run, _mock_res):
        vk = get_engine("valkey")
        # provision new user: _user_exists -> NO, _apply_acl_and_reload -> OK
        mock_exec.side_effect = [
            (0, "NO\n", ""),
            (0, "OK\n", ""),
        ]
        res = vk.provision("acme", "laravel", password="VkSecret_123")
        self.assertEqual(res.status, "created")
        self.assertEqual(res.username, "acme_laravel")
        self.assertEqual(res.boundary_host, "valkey")
        self.assertEqual(res.boundary_port, 6379)
        self.assertIn("CACHE_PREFIX=acme_laravel:", res.env_snippet)
        acl_line = mock_exec.call_args_list[1].kwargs["env"]["STRATUM_ACL_LINE"]
        self.assertIn("~acme_laravel:* &acme_laravel:*", acl_line)
        self.assertIn("-@dangerous -acl -config", acl_line)
        self.assertNotIn("VkSecret_123", " ".join(mock_exec.call_args_list[1].args[1]))

        # idempotent existing user
        mock_exec.side_effect = [(0, "YES\n", "")]
        res_idemp = vk.provision("acme", "laravel", rotate_password=False)
        self.assertEqual(res_idemp.status, "already_exists")
        self.assertEqual(res_idemp.password, "")

        # rotate password
        mock_exec.side_effect = [(0, "YES\n", ""), (0, "OK\n", "")]
        res_rot = vk.rotate_password("acme", "laravel", password="VkNew_456")
        self.assertEqual(res_rot.status, "rotated")
        self.assertEqual(res_rot.password, "VkNew_456")

        # drop user
        mock_exec.side_effect = [(0, "OK\n", "")]
        res_drop = vk.drop("acme", "laravel", dry_run=False)
        self.assertEqual(res_drop["status"], "dropped")

        with self.assertRaises(ProvisioningError):
            vk.backup("acme", "laravel", None)


if __name__ == "__main__":
    unittest.main()
