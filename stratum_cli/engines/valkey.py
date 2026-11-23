"""
Stratum CLI — Valkey 8.1 In-Memory Cache & Prefix ACL Driver
=============================================================

Manages isolated per-service Valkey ACL users (`<org>_<service>`) scoped strictly
to key prefix `~<org>_<service>:*` and Pub/Sub prefix `&<org>_<service>:*`,
with high-risk administrative commands disabled and live hot-reload via the
container-local least-privilege `stratum_acl` user (`-@all +acl|load +ping`).
"""

import subprocess
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Optional

from ..core.config import generate_secure_password, validate_slug, validate_tenant_identifier
from ..core.docker import exec_in_container, is_container_running
from ..core.exceptions import ProvisioningError
from .base import BaseDatabaseEngine, ProvisioningResult, register_engine

ACL_PERMISSIONS = (
    "+@all -@dangerous -acl -config -module -debug -shutdown "
    "-flushall -flushdb -save -bgsave -bgrewriteaof -replicaof -slaveof -keys"
)


@register_engine("valkey")
class ValkeyEngine(BaseDatabaseEngine):
    """Concrete provider for sovereign per-organization Valkey 8.1 ACL cache."""

    @property
    def engine_name(self) -> str:
        return "Valkey 8.1 ACL Cache"

    @property
    def target_container(self) -> str:
        return "stratum-org-<org>-valkey"

    @staticmethod
    def _validate_password_value(password: Optional[str]) -> Optional[str]:
        if password is not None and (
            "\x00" in password or "\r" in password or "\n" in password or " " in password
        ):
            raise ProvisioningError(
                "Security Error: Whitespace, null bytes, and newlines are prohibited in Valkey passwords."
            )
        return password

    @staticmethod
    def resolve_org_valkey_container(org: str) -> str:
        """Discovers the Valkey container via `stratum.org`/`stratum.role=org-valkey` labels with deterministic fallback."""
        clean_org = validate_slug(org, "organization")
        try:
            res = subprocess.run(
                [
                    "docker", "ps",
                    "--filter", f"label=stratum.org={clean_org}",
                    "--filter", "label=stratum.role=org-valkey",
                    "--format", "{{.Names}}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip().splitlines()[0].strip()
        except Exception:
            pass
        return f"stratum-org-{clean_org}-valkey"

    @staticmethod
    def build_acl_line(user_name: str, password: str) -> str:
        """Builds a strict prefix-scoped Valkey 8.1 ACL rule string."""
        return (
            f"user {user_name} on >{password} "
            f"~{user_name}:* &{user_name}:* {ACL_PERMISSIONS}"
        )

    @staticmethod
    def _build_result(
        org: str,
        service: str,
        user_name: str,
        app_password: str,
        status: str,
    ) -> ProvisioningResult:
        host = "valkey"
        port = 6379
        prefix = f"{user_name}:"
        if status == "already_exists":
            uri = f"redis://{user_name}:<existing-password>@{host}:{port}/0"
            env_block = (
                f"# --- Stratum Valkey 8.1 ACL Cache (Tenant: {org.upper()} / {service}) ---\n"
                f"# ACL user '{user_name}' already exists; existing password preserved (idempotent).\n"
                f"# Re-run with --rotate-password or 'stratum db rotate-password -e valkey' to rotate.\n"
                f"CACHE_HOST={host}\n"
                f"CACHE_PORT={port}\n"
                f"CACHE_USER={user_name}\n"
                f"CACHE_PREFIX={prefix}"
            )
        else:
            safe_pw = urllib.parse.quote_plus(app_password)
            uri = f"redis://{user_name}:{safe_pw}@{host}:{port}/0"
            env_block = f"""# --- Stratum Valkey 8.1 ACL Cache (Tenant: {org.upper()} / {service}) ---
CACHE_HOST={host}
CACHE_PORT={port}
CACHE_USER={user_name}
CACHE_PASSWORD={app_password}
CACHE_PREFIX={prefix}
CACHE_URL={uri}"""

        return ProvisioningResult(
            engine_name="Valkey",
            tenant_org=org,
            tenant_service=service,
            database_name=f"{user_name}:*",
            username=user_name,
            password=app_password,
            boundary_host=host,
            boundary_port=port,
            connection_uri=uri,
            env_snippet=env_block,
            status=status,
        )

    def _user_exists(self, container: str, user_name: str) -> bool:
        code, out, _ = exec_in_container(
            container,
            [
                "sh", "-c",
                '[ -f /data/users.acl ] && grep -qE "^user ${STRATUM_ACL_USER} " /data/users.acl && echo YES || echo NO',
            ],
            env={"STRATUM_ACL_USER": user_name},
        )
        return code == 0 and out.strip().splitlines()[-1] == "YES"

    def _apply_acl_and_reload(self, container: str, user_name: str, acl_line: Optional[str]) -> None:
        script = (
            'set -e\n'
            'umask 077\n'
            'ACL_FILE="/data/users.acl"\n'
            'TMP_ACL="/data/users.acl.tmp"\n'
            '[ -f "$ACL_FILE" ] || : > "$ACL_FILE"\n'
            'grep -vE "^user ${STRATUM_ACL_USER} " "$ACL_FILE" > "$TMP_ACL" || true\n'
            'if [ -n "${STRATUM_ACL_LINE:-}" ]; then printf "%s\\n" "$STRATUM_ACL_LINE" >> "$TMP_ACL"; fi\n'
            'chmod 600 "$TMP_ACL"\n'
            'mv "$TMP_ACL" "$ACL_FILE"\n'
            'if [ ! -s /data/.acl_reload_token ]; then\n'
            '  echo "ERROR: Missing /data/.acl_reload_token for ACL LOAD" >&2\n'
            '  exit 1\n'
            'fi\n'
            'TOK="$(cat /data/.acl_reload_token)"\n'
            'REDISCLI_AUTH="$TOK" valkey-cli --user stratum_acl --no-auth-warning ACL LOAD\n'
        )
        env_map: Dict[str, str] = {"STRATUM_ACL_USER": user_name}
        if acl_line is not None:
            env_map["STRATUM_ACL_LINE"] = acl_line

        code, out, err = exec_in_container(
            container,
            ["sh", "-c", script],
            env=env_map,
        )
        if code != 0 or "OK" not in out:
            raise ProvisioningError(
                f"Valkey ACL update/reload failed in '{container}':\n{(err or out).strip()}"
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
        del with_db_admin  # Valkey ACL users never grant elevated admin commands
        user_name = validate_tenant_identifier(org, service)
        self._validate_password_value(password)

        if dry_run:
            return self._build_result(
                org=org,
                service=service,
                user_name=user_name,
                app_password=password or "<auto-generated-on-apply>",
                status="dry_run",
            )

        container = self.resolve_org_valkey_container(org)
        if not is_container_running(container):
            raise ProvisioningError(
                f"Container '{container}' is not running. Deploy stratum-org for '{org}' first."
            )

        exists = self._user_exists(container, user_name)
        if exists and not rotate_password:
            return self._build_result(
                org=org,
                service=service,
                user_name=user_name,
                app_password="",
                status="already_exists",
            )

        app_password = password or generate_secure_password(24)
        self._validate_password_value(app_password)
        acl_line = self.build_acl_line(user_name, app_password)
        self._apply_acl_and_reload(container, user_name, acl_line)

        return self._build_result(
            org=org,
            service=service,
            user_name=user_name,
            app_password=app_password,
            status="rotated" if exists else "created",
        )

    def drop(self, org: str, service: str, dry_run: bool = False) -> Dict[str, Any]:
        user_name = validate_tenant_identifier(org, service)
        if dry_run:
            return {
                "engine": "Valkey",
                "tenant_org": org,
                "tenant_service": service,
                "database": f"{user_name}:*",
                "username": user_name,
                "status": "dry_run",
            }

        container = self.resolve_org_valkey_container(org)
        if not is_container_running(container):
            raise ProvisioningError(
                f"Container '{container}' is not running. Deploy stratum-org for '{org}' before dropping ACL users."
            )

        self._apply_acl_and_reload(container, user_name, None)
        return {
            "engine": "Valkey",
            "tenant_org": org,
            "tenant_service": service,
            "database": f"{user_name}:*",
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
        user_name = validate_tenant_identifier(org, service)
        self._validate_password_value(password)
        app_password = password or generate_secure_password(24)
        self._validate_password_value(app_password)

        if dry_run:
            return self._build_result(
                org=org,
                service=service,
                user_name=user_name,
                app_password=password or "<auto-generated-on-apply>",
                status="dry_run",
            )

        container = self.resolve_org_valkey_container(org)
        if not is_container_running(container):
            raise ProvisioningError(
                f"Container '{container}' is not running. Deploy stratum-org for '{org}' first."
            )

        if not self._user_exists(container, user_name):
            raise ProvisioningError(
                f"Valkey ACL user '{user_name}' does not exist in '{container}'. Run 'stratum db create -e valkey' first."
            )

        acl_line = self.build_acl_line(user_name, app_password)
        self._apply_acl_and_reload(container, user_name, acl_line)
        return self._build_result(
            org=org,
            service=service,
            user_name=user_name,
            app_password=app_password,
            status="rotated",
        )

    def backup(self, org: str, service: str, output_dir: Path) -> Path:
        del org, service, output_dir
        raise ProvisioningError(
            "Valkey runs ephemerally (--save '' --appendonly no) for cache/queues; binary backups do not apply."
        )
