"""
Stratum CLI — PostgreSQL Persistence Engine Driver (Security-Hardened)
======================================================================

Educational Security Deep-Dive:
-------------------------------
1. Dedicated Per-Service Roles (`<org>_<service>`):
   Each workload receives its own least-privilege role and database so compromising
   one application does not expose peer services within the same organization.
2. Safe Stdin Streaming & Non-Dollar-Quoted Credentials:
   SQL statements are streamed via `stdin` to `psql -v ON_ERROR_STOP=1` instead of
   passing `-c` CLI arguments, eliminating host/container `ps` secret leaks and `DO $$`
   dollar-quote injection vectors. `PGPASSWORD` is injected strictly via child environment.
3. Idempotency & SCRAM-SHA-256 Enforcement:
   Re-running `provision(..., rotate_password=False)` preserves existing credentials
   without silent rotation, enforces `password_encryption = scram-sha-256`, and revokes
   default `PUBLIC` privileges on both database and `public` schema.
"""

import datetime
import os
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Optional

from ..core.config import (
    find_stratum_root,
    get_database_env,
    generate_secure_password,
    validate_tenant_identifier,
)
from ..core.docker import exec_in_container, is_container_running
from ..core.exceptions import ProvisioningError
from .base import BaseDatabaseEngine, ProvisioningResult, register_engine


@register_engine("postgres")
@register_engine("postgresql")
class PostgresEngine(BaseDatabaseEngine):
    """Concrete provider for PostgreSQL 16+ relational engine."""

    @property
    def engine_name(self) -> str:
        return "PostgreSQL Relational Engine"

    @property
    def target_container(self) -> str:
        return "stratum-database-postgres"

    @staticmethod
    def _validate_password_value(password: Optional[str]) -> Optional[str]:
        if password is not None and ("\x00" in password or "\r" in password or "\n" in password):
            raise ProvisioningError(
                "Security Error: Null bytes and newline characters are prohibited in database parameters."
            )
        return password

    def _get_admin_context(self) -> Dict[str, Any]:
        root = self.root_dir or find_stratum_root()
        db_env = get_database_env(root)
        admin_user = db_env.get("POSTGRES_USER", "stratum_admin")
        admin_db = db_env.get("POSTGRES_DB", "stratum_db")
        admin_pass = db_env.get("POSTGRES_PASSWORD", "")
        pg_env = {"PGPASSWORD": admin_pass} if admin_pass else None
        return {
            "admin_user": admin_user,
            "admin_db": admin_db,
            "admin_pass": admin_pass,
            "pg_env": pg_env,
        }

    def _run_psql(
        self,
        sql: str,
        admin_user: str,
        target_db: str,
        pg_env: Optional[Dict[str, str]],
        tuples_only: bool = False,
    ) -> str:
        cmd = ["psql", "-v", "ON_ERROR_STOP=1", "-U", admin_user, "-d", target_db]
        if tuples_only:
            cmd.extend(["-Atq", "-F", "|"])
        code, out, err = exec_in_container(
            self.target_container,
            cmd,
            env=pg_env,
            stdin_data=sql,
        )
        if code != 0:
            raise ProvisioningError(
                f"PostgreSQL execution failed on database '{target_db}':\n{(err or out).strip()}"
            )
        return out

    def _verify_scram_sha_256(self, admin_user: str, admin_db: str, pg_env: Optional[Dict[str, str]]) -> None:
        out = self._run_psql(
            "SHOW password_encryption;\n",
            admin_user=admin_user,
            target_db=admin_db,
            pg_env=pg_env,
            tuples_only=True,
        )
        enc_mode = out.strip().lower()
        if enc_mode != "scram-sha-256":
            raise ProvisioningError(
                f"Security Error: PostgreSQL 'password_encryption' is '{enc_mode or 'unknown'}', "
                "expected 'scram-sha-256'. Configure password_encryption=scram-sha-256 before provisioning."
            )

    @staticmethod
    def _build_result(
        org: str,
        service: str,
        db_name: str,
        user_name: str,
        app_password: str,
        status: str,
    ) -> ProvisioningResult:
        host = "stratum-database-nginx"
        port = 5432
        if status == "already_exists":
            uri = f"postgresql://{user_name}:<existing-password>@{host}:{port}/{db_name}"
            env_block = (
                f"# --- Stratum Boundary Persistence (Tenant: {org.upper()} / {service}) ---\n"
                f"# Role '{user_name}' already exists; existing password preserved (idempotent).\n"
                f"# Re-run with --rotate-password or 'stratum db rotate-password' to rotate credentials.\n"
                f"STRATUM_DB_HOST={host}\n"
                f"DB_USER={user_name}\n"
                f"DB_NAME={db_name}"
            )
        else:
            safe_password = urllib.parse.quote_plus(app_password)
            uri = f"postgresql://{user_name}:{safe_password}@{host}:{port}/{db_name}"
            env_block = f"""# --- Stratum Boundary Persistence (Tenant: {org.upper()} / {service}) ---
STRATUM_DB_HOST={host}
DB_USER={user_name}
DB_PASSWORD={app_password}
DB_NAME={db_name}
DATABASE_URL={uri}"""

        return ProvisioningResult(
            engine_name="PostgreSQL",
            tenant_org=org,
            tenant_service=service,
            database_name=db_name,
            username=user_name,
            password=app_password,
            boundary_host=host,
            boundary_port=port,
            connection_uri=uri,
            env_snippet=env_block,
            status=status,
        )

    def provision(
        self,
        org: str,
        service: str,
        password: Optional[str] = None,
        rotate_password: bool = False,
        with_db_admin: bool = False,
        dry_run: bool = False,
    ) -> ProvisioningResult:
        db_name = validate_tenant_identifier(org, service)
        user_name = db_name
        self._validate_password_value(password)

        if dry_run:
            preview_pw = password or "<auto-generated-on-apply>"
            return self._build_result(
                org=org,
                service=service,
                db_name=db_name,
                user_name=user_name,
                app_password=preview_pw,
                status="dry_run",
            )

        if not is_container_running(self.target_container):
            raise ProvisioningError(
                f"Container '{self.target_container}' is not running. "
                "Deploy stratum-core/database before provisioning tenants."
            )

        ctx = self._get_admin_context()
        admin_user = ctx["admin_user"]
        admin_db = ctx["admin_db"]
        pg_env = ctx["pg_env"]

        # 1. Verify strong password hashing algorithm
        self._verify_scram_sha_256(admin_user, admin_db, pg_env)

        # 2. Inspect existing role & database state (without mutating credentials)
        probe_sql = (
            f"SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{user_name}'), "
            f"EXISTS(SELECT 1 FROM pg_database WHERE datname = '{db_name}');\n"
        )
        probe_out = self._run_psql(
            probe_sql,
            admin_user=admin_user,
            target_db=admin_db,
            pg_env=pg_env,
            tuples_only=True,
        ).strip()
        parts = probe_out.splitlines()[-1].split("|") if probe_out else ["f", "f"]
        role_exists = parts[0].strip().lower() in ("t", "true", "1")
        db_exists = len(parts) > 1 and parts[1].strip().lower() in ("t", "true", "1")

        # 3. Create or conditionally rotate role password (strictly no DO $$ block)
        if not role_exists:
            app_password = password or generate_secure_password(24)
            self._validate_password_value(app_password)
            escaped_password = app_password.replace("'", "''")
            role_sql = (
                "SET standard_conforming_strings = on;\n"
                f'CREATE ROLE "{user_name}" WITH LOGIN PASSWORD \'{escaped_password}\';\n'
            )
            self._run_psql(role_sql, admin_user=admin_user, target_db=admin_db, pg_env=pg_env)
            status = "created"
        elif rotate_password:
            app_password = password or generate_secure_password(24)
            self._validate_password_value(app_password)
            escaped_password = app_password.replace("'", "''")
            role_sql = (
                "SET standard_conforming_strings = on;\n"
                f'ALTER ROLE "{user_name}" WITH LOGIN PASSWORD \'{escaped_password}\';\n'
            )
            self._run_psql(role_sql, admin_user=admin_user, target_db=admin_db, pg_env=pg_env)
            status = "rotated"
        else:
            app_password = ""
            status = "already_exists"

        # 4. Create isolated database if missing
        if not db_exists:
            self._run_psql(
                f'CREATE DATABASE "{db_name}" OWNER "{user_name}";\n',
                admin_user=admin_user,
                target_db=admin_db,
                pg_env=pg_env,
            )

        # 5. Enforce least-privilege isolation (revoke PUBLIC access on DB & public schema)
        db_priv_sql = (
            f'REVOKE ALL ON DATABASE "{db_name}" FROM PUBLIC;\n'
            f'ALTER DATABASE "{db_name}" OWNER TO "{user_name}";\n'
            f'GRANT ALL PRIVILEGES ON DATABASE "{db_name}" TO "{user_name}";\n'
        )
        self._run_psql(db_priv_sql, admin_user=admin_user, target_db=admin_db, pg_env=pg_env)

        schema_sql = (
            "REVOKE ALL ON SCHEMA public FROM PUBLIC;\n"
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC;\n"
            f'GRANT ALL ON SCHEMA public TO "{user_name}";\n'
        )
        self._run_psql(schema_sql, admin_user=admin_user, target_db=db_name, pg_env=pg_env)

        return self._build_result(
            org=org,
            service=service,
            db_name=db_name,
            user_name=user_name,
            app_password=app_password,
            status=status,
        )

    def drop(self, org: str, service: str, dry_run: bool = False) -> Dict[str, Any]:
        db_name = validate_tenant_identifier(org, service)
        user_name = db_name

        if dry_run:
            return {
                "engine": "PostgreSQL",
                "tenant_org": org,
                "tenant_service": service,
                "database": db_name,
                "username": user_name,
                "status": "dry_run",
            }

        if not is_container_running(self.target_container):
            raise ProvisioningError(
                f"Container '{self.target_container}' is not running. "
                "Deploy stratum-core/database before dropping tenant databases."
            )

        ctx = self._get_admin_context()
        drop_sql = (
            "SELECT pg_terminate_backend(pid) "
            f"FROM pg_stat_activity WHERE datname = '{db_name}' AND pid <> pg_backend_pid();\n"
            f'DROP DATABASE IF EXISTS "{db_name}";\n'
            f'DROP ROLE IF EXISTS "{user_name}";\n'
        )
        self._run_psql(
            drop_sql,
            admin_user=ctx["admin_user"],
            target_db=ctx["admin_db"],
            pg_env=ctx["pg_env"],
        )

        return {
            "engine": "PostgreSQL",
            "tenant_org": org,
            "tenant_service": service,
            "database": db_name,
            "username": user_name,
            "status": "dropped",
        }

    def rotate_password(
        self,
        org: str,
        service: str,
        password: Optional[str] = None,
        dry_run: bool = False,
    ) -> ProvisioningResult:
        db_name = validate_tenant_identifier(org, service)
        user_name = db_name
        self._validate_password_value(password)
        app_password = password or generate_secure_password(24)
        self._validate_password_value(app_password)

        if dry_run:
            return self._build_result(
                org=org,
                service=service,
                db_name=db_name,
                user_name=user_name,
                app_password=password or "<auto-generated-on-apply>",
                status="dry_run",
            )

        if not is_container_running(self.target_container):
            raise ProvisioningError(
                f"Container '{self.target_container}' is not running. "
                "Deploy stratum-core/database before rotating credentials."
            )

        ctx = self._get_admin_context()
        admin_user = ctx["admin_user"]
        admin_db = ctx["admin_db"]
        pg_env = ctx["pg_env"]

        self._verify_scram_sha_256(admin_user, admin_db, pg_env)

        probe = self._run_psql(
            f"SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{user_name}');\n",
            admin_user=admin_user,
            target_db=admin_db,
            pg_env=pg_env,
            tuples_only=True,
        ).strip().lower()
        if probe not in ("t", "true", "1"):
            raise ProvisioningError(
                f"PostgreSQL role '{user_name}' does not exist. Run 'stratum db create' first."
            )

        escaped_password = app_password.replace("'", "''")
        rotate_sql = (
            "SET standard_conforming_strings = on;\n"
            f'ALTER ROLE "{user_name}" WITH LOGIN PASSWORD \'{escaped_password}\';\n'
        )
        self._run_psql(rotate_sql, admin_user=admin_user, target_db=admin_db, pg_env=pg_env)

        return self._build_result(
            org=org,
            service=service,
            db_name=db_name,
            user_name=user_name,
            app_password=app_password,
            status="rotated",
        )

    def backup(self, org: str, service: str, output_dir: Path) -> Path:
        db_name = validate_tenant_identifier(org, service)
        if not is_container_running(self.target_container):
            raise ProvisioningError(
                f"Container '{self.target_container}' is not running. "
                "Deploy stratum-core/database before executing backups."
            )

        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

        # Path Traversal Prevention
        base_dir = output_dir.resolve()
        tenant_dir = (base_dir / org.strip().lower()).resolve()

        if os.path.commonpath([str(base_dir), str(tenant_dir)]) != str(base_dir):
            raise ProvisioningError(f"Path traversal detected in backup target directory: {tenant_dir}")

        tenant_dir.mkdir(parents=True, exist_ok=True)
        backup_file = tenant_dir / f"{db_name}_{timestamp}.pgdump"

        ctx = self._get_admin_context()
        cmd = ["docker", "exec"]
        proc_env = None
        if ctx["admin_pass"]:
            cmd.extend(["-e", "PGPASSWORD"])
            proc_env = os.environ.copy()
            proc_env["PGPASSWORD"] = ctx["admin_pass"]
        cmd.extend([self.target_container, "pg_dump", "-U", ctx["admin_user"], "-Fc", db_name])

        with open(backup_file, "wb") as f:
            res = subprocess.run(cmd, env=proc_env, stdout=f, stderr=subprocess.PIPE, check=False)

        if res.returncode != 0:
            if backup_file.exists():
                backup_file.unlink()
            raise ProvisioningError(f"PostgreSQL backup failed:\n{res.stderr.decode('utf-8', errors='ignore')}")

        if os.name != "nt":
            os.chmod(backup_file, 0o600)

        return backup_file
