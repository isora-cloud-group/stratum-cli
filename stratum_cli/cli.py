"""
Stratum CLI - Main Application Dispatcher & CLI Router (Dynamic Architecture)
=============================================================================
"""

import argparse
import sys
from . import __version__
from .commands.backup import backup_tenant_db
from .commands.config_cmd import get_configuration_key, set_configuration_key, show_configuration
from .commands.db import (
    create_tenant_db,
    drop_tenant_db,
    list_engines,
    rotate_tenant_db_password,
)
from .commands.doctor import run_diagnostics
from .commands.org_cmd import create_organization, delete_organization
from .commands.route_cmd import (
    add_route,
    list_routes,
    reload_routes,
    remove_route,
    unique_org_route,
)
from .commands.secret_cmd import generate_secrets_command
from .commands.status import show_platform_status
from .core.config import set_override_core_path
from .core.exceptions import StratumError
from .core.i18n import get_language, set_language, t


def build_parser() -> argparse.ArgumentParser:
    """Constructs the complete CLI argument parser hierarchy with i18n support."""
    parser = argparse.ArgumentParser(
        prog="stratum",
        description=t("cli_desc"),
        epilog=t("cli_epilog"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=(
            f"Stratum CLI v{__version__} | Distributed by Isora Cloud Group · "
            "Copyright & Architecture: Sandra Gabriela Puerto Torres (SGPT) · "
            "Powered by: Google Antigravity AI"
        ),
    )
    parser.add_argument(
        "-l", "--lang",
        choices=["en", "es"],
        default=get_language(),
        help=t("lang_help"),
    )
    parser.add_argument(
        "-C", "--core-path",
        help=t("arg_core_path"),
    )

    subparsers = parser.add_subparsers(dest="command", help="Available Stratum commands")

    # =========================================================================
    # 1. ORGANIZATION ISLAND COMMANDS ('stratum org ...')
    # =========================================================================
    org_parser = subparsers.add_parser("org", help=t("cmd_org"))
    org_sub = org_parser.add_subparsers(dest="org_command")

    org_create = org_sub.add_parser("create", help=t("cmd_org_create"))
    org_create.add_argument("org", help=t("arg_org"))
    org_create.add_argument("--org-dir", default=None, help=t("arg_org_dir"))
    org_create.add_argument("--valkey-password", default=None, help=t("arg_valkey_password"))
    org_create.add_argument("--tunnel-subnet", default=None, help=t("arg_tunnel_subnet"))
    org_create.add_argument("--dry-run", action="store_true", help=t("arg_dry_run"))

    org_delete = org_sub.add_parser("delete", help=t("cmd_org_delete"))
    org_delete.add_argument("org", help=t("arg_org"))
    org_delete.add_argument("--org-dir", default=None, help=t("arg_org_dir"))
    org_delete.add_argument("--dry-run", action="store_true", help=t("arg_dry_run"))
    org_delete.add_argument("-y", "--yes", action="store_true", help=t("arg_yes"))

    # =========================================================================
    # 2. DATABASE COMMANDS ('stratum db ...')
    # =========================================================================
    db_parser = subparsers.add_parser("db", help=t("cmd_db"))
    db_sub = db_parser.add_subparsers(dest="db_command")

    create_parser = db_sub.add_parser("create", help=t("cmd_db_create"))
    create_parser.add_argument("org", help=t("arg_org"))
    create_parser.add_argument("service", help=t("arg_service"))
    create_parser.add_argument(
        "-e", "--engine",
        default="mongo",
        choices=["mongo", "mongodb", "postgres", "postgresql"],
        help=t("arg_engine"),
    )
    create_parser.add_argument("-p", "--password", default=None, help=t("arg_password"))
    create_parser.add_argument("--password-stdin", action="store_true", help=t("arg_password_stdin"))
    create_parser.add_argument("--rotate-password", action="store_true", help=t("arg_rotate_password"))
    create_parser.add_argument("--with-db-admin", action="store_true", help=t("arg_with_db_admin"))
    create_parser.add_argument("--dry-run", action="store_true", help=t("arg_dry_run"))

    drop_parser = db_sub.add_parser("drop", help=t("cmd_db_drop"))
    drop_parser.add_argument("org", help=t("arg_org"))
    drop_parser.add_argument("service", help=t("arg_service"))
    drop_parser.add_argument(
        "-e", "--engine",
        default="mongo",
        choices=["mongo", "mongodb", "postgres", "postgresql"],
        help=t("arg_engine"),
    )
    drop_parser.add_argument("--dry-run", action="store_true", help=t("arg_dry_run"))
    drop_parser.add_argument("-y", "--yes", action="store_true", help=t("arg_yes"))

    rot_parser = db_sub.add_parser("rotate-password", help=t("cmd_db_rotate"))
    rot_parser.add_argument("org", help=t("arg_org"))
    rot_parser.add_argument("service", help=t("arg_service"))
    rot_parser.add_argument(
        "-e", "--engine",
        default="mongo",
        choices=["mongo", "mongodb", "postgres", "postgresql"],
        help=t("arg_engine"),
    )
    rot_parser.add_argument("--password-stdin", action="store_true", help=t("arg_password_stdin"))
    rot_parser.add_argument("--dry-run", action="store_true", help=t("arg_dry_run"))

    db_sub.add_parser("list-engines", help=t("cmd_db_list"))

    # =========================================================================
    # 3. ROUTE COMMANDS ('stratum route ...')
    # =========================================================================
    route_parser = subparsers.add_parser("route", help=t("cmd_route"))
    route_sub = route_parser.add_subparsers(dest="route_command")

    r_add = route_sub.add_parser("add", help=t("cmd_route_add"))
    r_add.add_argument("org", help=t("arg_org"))
    r_add.add_argument("service", help=t("arg_service"))
    r_add.add_argument("target_pos", nargs="?", default=None, help=argparse.SUPPRESS)
    r_add.add_argument("-d", "--domain", help=t("arg_domain"))
    r_add.add_argument("-t", "--target", help=t("arg_target"))
    r_add.add_argument("--push-target", default=None, help=t("arg_push_target"))
    r_add.add_argument("--ingress-subnet", default=None, help=t("arg_ingress_subnet"))
    r_add.add_argument("--no-websocket", action="store_true", help=t("arg_no_websocket"))
    r_add.add_argument("--max-body", default="100M", help=t("arg_max_body"))
    r_add.add_argument("--org-dir", help=t("arg_org_dir"))
    r_add.add_argument("--no-reload", action="store_true", help=t("arg_no_reload"))

    r_list = route_sub.add_parser("list", help=t("cmd_route_list"))
    r_list.add_argument("org", help=t("arg_org"))
    r_list.add_argument("--org-dir", help=t("arg_org_dir"))

    r_rm = route_sub.add_parser("remove", help=t("cmd_route_remove"))
    r_rm.add_argument("org", help=t("arg_org"))
    r_rm.add_argument("service", help=t("arg_service"))
    r_rm.add_argument("--org-dir", help=t("arg_org_dir"))
    r_rm.add_argument("--no-reload", action="store_true", help=t("arg_no_reload"))

    r_rel = route_sub.add_parser("reload", help=t("cmd_route_reload"))
    r_rel.add_argument("org", help=t("arg_org"))
    r_rel.add_argument("--org-dir", help=t("arg_org_dir"))

    r_uo = route_sub.add_parser("unique-org", help=t("cmd_route_unique_org"))
    r_uo.add_argument("project", help=t("arg_project"))
    r_uo.add_argument("--port", type=int, default=80, help=t("arg_unique_port"))
    r_uo.add_argument("-d", "--domain", default=None, help=t("arg_domain"))
    r_uo.add_argument("--check", action="store_true", help=t("arg_unique_check"))

    # =========================================================================
    # 4. BACKUP COMMANDS ('stratum backup ...')
    # =========================================================================
    bk_parser = subparsers.add_parser("backup", help=t("cmd_bk"))
    bk_parser.add_argument("org", help=t("arg_org"))
    bk_parser.add_argument("service", help=t("arg_service"))
    bk_parser.add_argument(
        "-e", "--engine",
        default="mongo",
        choices=["mongo", "mongodb", "postgres", "postgresql"],
        help=t("arg_engine"),
    )
    bk_parser.add_argument("-o", "--output-dir", default=None, help=t("arg_output_dir"))

    # =========================================================================
    # 5. CONFIGURATION COMMANDS ('stratum config ...')
    # =========================================================================
    cfg_parser = subparsers.add_parser("config", help=t("cmd_config"))
    cfg_sub = cfg_parser.add_subparsers(dest="config_command")

    cfg_sub.add_parser("show", help=t("cmd_config_show"))

    cfg_set = cfg_sub.add_parser("set", help=t("cmd_config_set"))
    cfg_set.add_argument("key", help=t("arg_config_key"))
    cfg_set.add_argument("value", help=t("arg_config_value"))

    cfg_get = cfg_sub.add_parser("get", help=t("cmd_config_get"))
    cfg_get.add_argument("key", help=t("arg_config_key"))

    # =========================================================================
    # 6. STATUS & DIAGNOSTICS ('stratum status', 'stratum doctor')
    # =========================================================================
    subparsers.add_parser("status", help=t("cmd_status"))
    doc_parser = subparsers.add_parser("doctor", help=t("cmd_doctor"))
    doc_parser.add_argument("--live-probes", action="store_true", help=t("arg_live_probes"))

    # =========================================================================
    # 7. CRYPTOGRAPHIC SECRETS & PASSWORDS ('stratum secret')
    # =========================================================================
    sec_parser = subparsers.add_parser("secret", help=t("cmd_secret"))
    sec_parser.add_argument("-l", "--length", type=int, default=32, help=t("arg_secret_length"))
    sec_parser.add_argument("-n", "--count", type=int, default=1, help=t("arg_secret_count"))
    sec_parser.add_argument("-q", "--quiet", action="store_true", help=t("arg_secret_quiet"))
    sec_parser.add_argument("-o", "--offline", action="store_true", help=t("arg_secret_offline"))
    sec_parser.add_argument("--atmospheric", action="store_true", help=t("arg_secret_atmospheric"))

    return parser


def main():
    """Main CLI execution router with dynamic language and core-path resolution."""
    if hasattr(sys.stdout, "reconfigure") and sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    for idx, arg in enumerate(sys.argv[:-1]):
        if arg == "--lang" or (arg == "-l" and sys.argv[idx + 1].strip().lower() in ("en", "es")):
            set_language(sys.argv[idx + 1])
        elif arg in ("--core-path", "-C"):
            set_override_core_path(sys.argv[idx + 1])

    parser = build_parser()
    args = parser.parse_args()

    if getattr(args, "lang", None):
        set_language(args.lang)
    if getattr(args, "core_path", None):
        set_override_core_path(args.core_path)

    if not args.command:
        parser.print_help()
        sys.exit(0)

    try:
        if args.command == "org":
            if args.org_command == "create":
                create_organization(
                    org=args.org,
                    org_dir=args.org_dir,
                    valkey_password=args.valkey_password,
                    tunnel_subnet=args.tunnel_subnet,
                    dry_run=args.dry_run,
                )
            elif args.org_command == "delete":
                delete_organization(
                    org=args.org,
                    org_dir=args.org_dir,
                    dry_run=args.dry_run,
                    yes=args.yes,
                )
            else:
                parser.parse_args(["org", "--help"])
        elif args.command == "db":
            if args.db_command == "create":
                create_tenant_db(
                    org=args.org,
                    service=args.service,
                    engine=args.engine,
                    password=args.password,
                    rotate_password=args.rotate_password,
                    password_stdin=args.password_stdin,
                    with_db_admin=args.with_db_admin,
                    dry_run=args.dry_run,
                )
            elif args.db_command == "drop":
                drop_tenant_db(
                    org=args.org,
                    service=args.service,
                    engine=args.engine,
                    dry_run=args.dry_run,
                    yes=args.yes,
                )
            elif args.db_command == "rotate-password":
                rotate_tenant_db_password(
                    org=args.org,
                    service=args.service,
                    engine=args.engine,
                    password_stdin=args.password_stdin,
                    dry_run=args.dry_run,
                )
            elif args.db_command == "list-engines":
                list_engines()
            else:
                parser.parse_args(["db", "--help"])
        elif args.command == "route":
            if args.route_command == "add":
                effective_target = args.target or getattr(args, "target_pos", None)
                add_route(
                    org=args.org,
                    service=args.service,
                    domain=args.domain,
                    target=effective_target,
                    websocket=not args.no_websocket,
                    max_body=args.max_body,
                    org_dir=args.org_dir,
                    no_reload=args.no_reload,
                    push_target=args.push_target,
                    ingress_subnet=args.ingress_subnet,
                )
            elif args.route_command == "list":
                list_routes(org=args.org, org_dir=args.org_dir)
            elif args.route_command == "remove":
                remove_route(
                    org=args.org,
                    service=args.service,
                    org_dir=args.org_dir,
                    no_reload=args.no_reload,
                )
            elif args.route_command == "reload":
                reload_routes(org=args.org, org_dir=args.org_dir)
            elif args.route_command == "unique-org":
                unique_org_route(
                    project=args.project,
                    port=args.port,
                    domain=args.domain,
                    check=args.check,
                )
            else:
                parser.parse_args(["route", "--help"])
        elif args.command == "backup":
            backup_tenant_db(args.org, args.service, args.engine, args.output_dir)
        elif args.command == "config":
            if args.config_command == "show":
                show_configuration()
            elif args.config_command == "set":
                set_configuration_key(args.key, args.value)
            elif args.config_command == "get":
                get_configuration_key(args.key)
            else:
                parser.parse_args(["config", "--help"])
        elif args.command == "status":
            show_platform_status()
        elif args.command == "doctor":
            run_diagnostics(live_probes=args.live_probes)
        elif args.command == "secret":
            effective_offline = True if (args.offline or not getattr(args, "atmospheric", False)) else False
            generate_secrets_command(
                length=args.length,
                count=args.count,
                quiet=args.quiet,
                offline=effective_offline,
            )
    except StratumError as err:
        print(f"[-] Error: {err.message}", file=sys.stderr)
        sys.exit(err.exit_code)


if __name__ == "__main__":
    main()
