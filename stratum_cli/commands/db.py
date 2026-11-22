"""
Stratum CLI — Database Command Controller
=========================================

Orchestrates isolated tenant persistence provisioning, deletion, and credential
rotation through polymorphic engine drivers (MongoEngine, PostgresEngine).
"""

import sys
from typing import Optional

from ..core.config import validate_tenant_identifier
from ..core.exceptions import ProvisioningError, StratumError
from ..core.i18n import t
from ..engines import get_engine, list_registered_engines


def _read_password_from_stdin() -> str:
    """Reads a single password line from stdin without trailing newline characters."""
    raw = sys.stdin.readline()
    if not raw:
        raise ProvisioningError("No password received on standard input (--password-stdin).")
    pw = raw.rstrip("\r\n")
    if not pw:
        raise ProvisioningError("Empty password received on standard input (--password-stdin).")
    return pw


def _print_provisioning_result(res) -> None:
    print("=" * 80)
    if res.status == "dry_run":
        print(t("prov_dry_run_title", engine=res.engine_name))
    elif res.status == "already_exists":
        print(t("prov_exists_title", engine=res.engine_name))
    elif res.status == "rotated":
        print(t("prov_rotated_title", engine=res.engine_name))
    else:
        print(t("prov_success_title", engine=res.engine_name))
    print("=" * 80)
    print(t("prov_org", org=res.tenant_org.upper()))
    print(t("prov_service", service=res.tenant_service))
    print(t("prov_db", db=res.database_name))
    print(t("prov_user", user=res.username))
    if res.status == "already_exists":
        print(t("prov_password", password="<UNCHANGED — preserved; use --rotate-password to rotate>"))
    else:
        print(t("prov_password", password=res.password))
    print(t("prov_proxy", host=res.boundary_host, port=res.boundary_port))
    print("-" * 80)
    print(t("prov_uri_header"))
    print(f"  {res.connection_uri}")
    print("-" * 80)
    print(t("prov_env_header"))
    print(f"\n{res.env_snippet}\n")
    print("=" * 80)


def create_tenant_db(
    org: str,
    service: str,
    engine: str,
    password: Optional[str] = None,
    rotate_password: bool = False,
    password_stdin: bool = False,
    with_db_admin: bool = False,
    dry_run: bool = False,
) -> None:
    """
    Orchestrates the creation of an isolated `<org>_<service>` database and role.
    """
    try:
        if password is not None and password_stdin:
            raise ProvisioningError("Cannot specify both --password and --password-stdin.")

        effective_password = password
        if password is not None:
            print(t("db_cli_password_warn"), file=sys.stderr)
        elif password_stdin:
            effective_password = _read_password_from_stdin()

        driver = get_engine(engine)
        res = driver.provision(
            org=org,
            service=service,
            password=effective_password,
            rotate_password=rotate_password,
            with_db_admin=with_db_admin,
            dry_run=dry_run,
        )
        _print_provisioning_result(res)

    except StratumError as err:
        print(f"[-] Error: {err.message}", file=sys.stderr)
        sys.exit(err.exit_code)
    except Exception as exc:
        print(f"[-] Unexpected Error: {exc}", file=sys.stderr)
        sys.exit(1)


def drop_tenant_db(
    org: str,
    service: str,
    engine: str,
    dry_run: bool = False,
    yes: bool = False,
) -> None:
    """Drops an isolated tenant database and dedicated `<org>_<service>` role/user."""
    try:
        ident = validate_tenant_identifier(org, service)
        if not dry_run and not yes:
            if not sys.stdin.isatty():
                print(
                    f"[-] Error: Dropping database '{ident}' requires --yes in non-interactive mode.",
                    file=sys.stderr,
                )
                sys.exit(1)
            confirm = input(f"[!] Type '{ident}' to permanently drop database and role '{ident}': ").strip()
            if confirm != ident:
                print("[-] Confirmation mismatch. Aborted.", file=sys.stderr)
                sys.exit(1)

        driver = get_engine(engine)
        result = driver.drop(org=org, service=service, dry_run=dry_run)

        print("=" * 80)
        if result.get("status") == "dry_run":
            print(f"[DRY-RUN] STRATUM TENANT DATABASE DROP PREVIEW ({result['engine']})")
        else:
            print(f"[+] STRATUM TENANT DATABASE DROPPED ({result['engine']})")
        print("=" * 80)
        print(f"  Database ........... : {result['database']}")
        print(f"  Role / User ........ : {result['username']}")
        print(f"  Status ............. : {result['status']}")
        print("=" * 80)

    except StratumError as err:
        print(f"[-] Error: {err.message}", file=sys.stderr)
        sys.exit(err.exit_code)
    except Exception as exc:
        print(f"[-] Unexpected Error: {exc}", file=sys.stderr)
        sys.exit(1)


def rotate_tenant_db_password(
    org: str,
    service: str,
    engine: str,
    password_stdin: bool = False,
    dry_run: bool = False,
) -> None:
    """Rotates the password of an existing `<org>_<service>` tenant role/user."""
    try:
        effective_password = _read_password_from_stdin() if password_stdin else None
        driver = get_engine(engine)
        res = driver.rotate_password(
            org=org,
            service=service,
            password=effective_password,
            dry_run=dry_run,
        )
        _print_provisioning_result(res)

    except StratumError as err:
        print(f"[-] Error: {err.message}", file=sys.stderr)
        sys.exit(err.exit_code)
    except Exception as exc:
        print(f"[-] Unexpected Error: {exc}", file=sys.stderr)
        sys.exit(1)


def list_engines() -> None:
    """Prints all registered database engines available in the platform."""
    engines = list_registered_engines()
    print("Available Stratum persistence engines:")
    for name, cls in engines.items():
        print(f"  - {name:<12} ({cls.__name__})")
