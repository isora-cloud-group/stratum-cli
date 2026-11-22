"""
Stratum CLI — MongoDB Persistence Engine Driver (Security-Hardened)
===================================================================

Educational Security Deep-Dive:
-------------------------------
1. Dedicated Per-Service Accounts & Least Privilege:
   Provisions dedicated `<org>_<service>` credentials scoped strictly to `<org>_<service>`
   with `readWrite` only by default (`dbAdmin` granted only when `with_db_admin=True`).
2. Zero CLI-Arg Secrets (`stdin` JS + `process.env`):
   Executes `mongosh --quiet --file /dev/stdin` and authenticates inside JavaScript via
   `db.getSiblingDB("admin").auth(process.env.MONGO_ADMIN_USER, process.env.MONGO_ADMIN_PASS)`.
   Neither root credentials nor tenant passwords appear in `docker exec` or `mongosh` argv.
3. Idempotent Provisioning:
   Re-running `provision(..., rotate_password=False)` when the user already exists leaves
   existing credentials intact (`status="already_exists"`).
"""

import datetime
import json
import os
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.config import (
    find_stratum_root,
    get_database_env,
    generate_secure_password,
    validate_tenant_identifier,
)
from ..core.docker import exec_in_container, is_container_running
from ..core.exceptions import ProvisioningError
from .base import BaseDatabaseEngine, ProvisioningResult, register_engine


@register_engine("mongo")
@register_engine("mongodb")
class MongoEngine(BaseDatabaseEngine):
    """Concrete provider for MongoDB 7.x / 8.x document store."""

    @property
    def engine_name(self) -> str:
        return "MongoDB Document Engine"

    @property
    def target_container(self) -> str:
        return "stratum-database-mongodb"

    @staticmethod
    def _validate_password_value(password: Optional[str]) -> Optional[str]:
        if password is not None and ("\x00" in password or "\r" in password or "\n" in password):
            raise ProvisioningError(
                "Security Error: Null bytes and newline characters are prohibited in database parameters."
            )
        return password

    def _get_admin_context(self) -> Dict[str, str]:
        root = self.root_dir or find_stratum_root()
        db_env = get_database_env(root)
        root_user = db_env.get("MONGO_ROOT_USERNAME") or db_env.get("MONGO_ROOT_USER") or "stratum_admin"
        root_pass = db_env.get("MONGO_ROOT_PASSWORD", "")
        return {
            "root_user": root_user,
            "root_pass": root_pass,
        }

    def _run_mongosh(self, js_payload: str, mongo_env: Dict[str, str], root_user: str) -> str:
        cmd = ["mongosh", "--quiet", "--file", "/dev/stdin"]
        code, out, err = exec_in_container(
            self.target_container,
            cmd,
            env=mongo_env,
            stdin_data=js_payload,
        )
        if code != 0 or "ERROR:" in out:
            error_details = (err.strip() + "\n" + out.strip()).strip()
            raise ProvisioningError(
                f"MongoDB operation failed:\n{error_details}\n"
                f"Tip: Verify that user '{root_user}' and the password in database/.env match the initialized MongoDB root credentials."
            )
        return out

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
        port = 27017
        if status == "already_exists":
            uri = f"mongodb://{user_name}:<existing-password>@{host}:{port}/{db_name}?authSource={db_name}"
            env_block = (
                f"# --- Stratum Boundary Persistence (Tenant: {org.upper()} / {service}) ---\n"
                f"# User '{user_name}' already exists; existing password preserved (idempotent).\n"
                f"# Re-run with --rotate-password or 'stratum db rotate-password' to rotate credentials.\n"
                f"STRATUM_DB_HOST={host}\n"
                f"MONGO_APP_USER={user_name}\n"
                f"MONGO_DB_NAME={db_name}\n"
                f"MONGO_AUTH_SOURCE={db_name}"
            )
        else:
            safe_password = urllib.parse.quote_plus(app_password)
            uri = f"mongodb://{user_name}:{safe_password}@{host}:{port}/{db_name}?authSource={db_name}"
            env_block = f"""# --- Stratum Boundary Persistence (Tenant: {org.upper()} / {service}) ---
STRATUM_DB_HOST={host}
MONGO_APP_USER={user_name}
MONGO_APP_PASSWORD={app_password}
MONGO_DB_NAME={db_name}
MONGO_AUTH_SOURCE={db_name}
MONGO_URL={uri}"""

        return ProvisioningResult(
            engine_name="MongoDB",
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
                "Deploy stratum-core/database before provisioning tenants."
            )

        app_password = password or generate_secure_password(24)
        self._validate_password_value(app_password)

        ctx = self._get_admin_context()
        roles: List[Dict[str, str]] = [{"role": "readWrite", "db": db_name}]
        if with_db_admin:
            roles.append({"role": "dbAdmin", "db": db_name})

        js_roles = json.dumps(roles)
        js_rotate = "true" if rotate_password else "false"

        mongo_env = {
            "HOME": "/tmp",
            "MONGO_ADMIN_USER": ctx["root_user"],
            "MONGO_ADMIN_PASS": ctx["root_pass"],
            "MONGO_TENANT_DB": db_name,
            "MONGO_TENANT_USER": user_name,
            "MONGO_TENANT_PASS": app_password,
        }

        js_payload = f"""
try {{
    const adminUser = process.env.MONGO_ADMIN_USER || "";
    const adminPass = process.env.MONGO_ADMIN_PASS || "";
    if (adminPass) {{
        const authRes = db.getSiblingDB("admin").auth(adminUser, adminPass);
        if (!authRes || authRes.ok !== 1) {{
            throw new Error("Admin authentication failed");
        }}
    }}
    const targetDb = process.env.MONGO_TENANT_DB;
    const tenantUser = process.env.MONGO_TENANT_USER;
    const tenantPass = process.env.MONGO_TENANT_PASS;
    const rotatePassword = {js_rotate};
    const tenantRoles = {js_roles};
    const tdb = db.getSiblingDB(targetDb);
    const existing = tdb.getUser(tenantUser);
    if (!existing) {{
        tdb.createUser({{
            user: tenantUser,
            pwd: tenantPass,
            roles: tenantRoles
        }});
        print("STRATUM_STATUS:CREATED");
    }} else if (rotatePassword) {{
        tdb.changeUserPassword(tenantUser, tenantPass);
        print("STRATUM_STATUS:ROTATED");
    }} else {{
        print("STRATUM_STATUS:EXISTS");
    }}
}} catch (e) {{
    print("ERROR: " + (e && e.message ? e.message : e));
    quit(1);
}}
"""

        out = self._run_mongosh(js_payload, mongo_env=mongo_env, root_user=ctx["root_user"])

        if "STRATUM_STATUS:EXISTS" in out:
            status = "already_exists"
            final_password = ""
        elif "STRATUM_STATUS:ROTATED" in out:
            status = "rotated"
            final_password = app_password
        else:
            status = "created"
            final_password = app_password

        return self._build_result(
            org=org,
            service=service,
            db_name=db_name,
            user_name=user_name,
            app_password=final_password,
            status=status,
        )

    def drop(self, org: str, service: str, dry_run: bool = False) -> Dict[str, Any]:
        db_name = validate_tenant_identifier(org, service)
        user_name = db_name

        if dry_run:
            return {
                "engine": "MongoDB",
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
        mongo_env = {
            "HOME": "/tmp",
            "MONGO_ADMIN_USER": ctx["root_user"],
            "MONGO_ADMIN_PASS": ctx["root_pass"],
            "MONGO_TENANT_DB": db_name,
            "MONGO_TENANT_USER": user_name,
        }

        js_payload = """
try {
    const adminUser = process.env.MONGO_ADMIN_USER || "";
    const adminPass = process.env.MONGO_ADMIN_PASS || "";
    if (adminPass) {
        const authRes = db.getSiblingDB("admin").auth(adminUser, adminPass);
        if (!authRes || authRes.ok !== 1) {
            throw new Error("Admin authentication failed");
        }
    }
    const targetDb = process.env.MONGO_TENANT_DB;
    const tenantUser = process.env.MONGO_TENANT_USER;
    const tdb = db.getSiblingDB(targetDb);
    if (tdb.getUser(tenantUser)) {
        tdb.dropUser(tenantUser);
    }
    tdb.dropDatabase();
    print("STRATUM_STATUS:DROPPED");
} catch (e) {
    print("ERROR: " + (e && e.message ? e.message : e));
    quit(1);
}
"""
        self._run_mongosh(js_payload, mongo_env=mongo_env, root_user=ctx["root_user"])

        return {
            "engine": "MongoDB",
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
        mongo_env = {
            "HOME": "/tmp",
            "MONGO_ADMIN_USER": ctx["root_user"],
            "MONGO_ADMIN_PASS": ctx["root_pass"],
            "MONGO_TENANT_DB": db_name,
            "MONGO_TENANT_USER": user_name,
            "MONGO_TENANT_PASS": app_password,
        }

        js_payload = """
try {
    const adminUser = process.env.MONGO_ADMIN_USER || "";
    const adminPass = process.env.MONGO_ADMIN_PASS || "";
    if (adminPass) {
        const authRes = db.getSiblingDB("admin").auth(adminUser, adminPass);
        if (!authRes || authRes.ok !== 1) {
            throw new Error("Admin authentication failed");
        }
    }
    const targetDb = process.env.MONGO_TENANT_DB;
    const tenantUser = process.env.MONGO_TENANT_USER;
    const tenantPass = process.env.MONGO_TENANT_PASS;
    const tdb = db.getSiblingDB(targetDb);
    if (!tdb.getUser(tenantUser)) {
        throw new Error("MongoDB user '" + tenantUser + "' does not exist in database '" + targetDb + "'");
    }
    tdb.changeUserPassword(tenantUser, tenantPass);
    print("STRATUM_STATUS:ROTATED");
} catch (e) {
    print("ERROR: " + (e && e.message ? e.message : e));
    quit(1);
}
"""
        self._run_mongosh(js_payload, mongo_env=mongo_env, root_user=ctx["root_user"])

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

        # Path Traversal Prevention: Ensure destination is strictly resolved within output_dir
        base_dir = output_dir.resolve()
        tenant_dir = (base_dir / org.strip().lower()).resolve()

        if os.path.commonpath([str(base_dir), str(tenant_dir)]) != str(base_dir):
            raise ProvisioningError(f"Path traversal detected in backup target directory: {tenant_dir}")

        tenant_dir.mkdir(parents=True, exist_ok=True)
        backup_file = tenant_dir / f"{db_name}_{timestamp}.archive.gz"

        ctx = self._get_admin_context()
        proc_env = os.environ.copy()
        proc_env["HOME"] = "/tmp"
        proc_env["MONGO_ADMIN_USER"] = ctx["root_user"]
        proc_env["MONGO_ADMIN_PASS"] = ctx["root_pass"]
        proc_env["MONGO_TENANT_DB"] = db_name

        if ctx["root_pass"]:
            cmd = [
                "docker", "exec",
                "-e", "HOME",
                "-e", "MONGO_ADMIN_USER",
                "-e", "MONGO_ADMIN_PASS",
                "-e", "MONGO_TENANT_DB",
                self.target_container,
                "bash", "-c",
                'exec mongodump -u "$MONGO_ADMIN_USER" --authenticationDatabase admin '
                '--config <(printf "password: %s\\n" "$MONGO_ADMIN_PASS") '
                '--db "$MONGO_TENANT_DB" --gzip --archive',
            ]
        else:
            cmd = [
                "docker", "exec",
                "-e", "HOME",
                self.target_container,
                "mongodump", "--db", db_name, "--gzip", "--archive",
            ]

        with open(backup_file, "wb") as f:
            res = subprocess.run(cmd, env=proc_env, stdout=f, stderr=subprocess.PIPE, check=False)

        if res.returncode != 0:
            if backup_file.exists():
                backup_file.unlink()
            raise ProvisioningError(f"MongoDB backup failed:\n{res.stderr.decode('utf-8', errors='ignore')}")

        if os.name != "nt":
            os.chmod(backup_file, 0o600)

        return backup_file
