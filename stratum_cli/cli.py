"""
Stratum CLI - Main Application Dispatcher & CLI Router (Dynamic Architecture)
=============================================================================

Educational Overview:
---------------------
The CLI router serves as the central command dispatcher for the entire application.
It constructs a hierarchical command-tree using Python's standard `argparse` library.
Early pre-parsing of global parameters (`--lang`, `--core-path`) ensures that
localization and root paths are established before subcommands are executed.

Junior Study Note:
  Pre-parsing early flags before `parser.parse_args()` allows dynamic translation
  of subparser help text (`--help`) into the user's requested language before the full
  parser is built.
"""

import argparse
import sys
from . import __version__
from .commands.backup import backup_tenant_db
from .commands.config_cmd import get_configuration_key, set_configuration_key, show_configuration
from .commands.db import create_tenant_db, list_engines
from .commands.doctor import run_diagnostics
from .commands.secret_cmd import generate_secrets_command
from .commands.route_cmd import add_route, list_routes, reload_routes, remove_route
from .commands.status import show_platform_status
from .core.config import set_override_core_path
from .core.i18n import get_language, set_language, t


def build_parser() -> argparse.ArgumentParser:
    """Constructs the complete CLI argument parser hierarchy with i18n support."""
    parser = argparse.ArgumentParser(
        prog="stratum",
        description=t("cli_desc"),
        epilog=t("cli_epilog"),
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("-v", "--version", action="version", version=f"Stratum CLI v{__version__} | Distributed by Isora Cloud Group · Copyright & Architecture: Sandra Gabriela Puerto Torres (SGPT) · Powered by: Google Antigravity AI")
    parser.add_argument(
        "-l", "--lang",
        choices=["en", "es"],
        default=get_language(),
        help=t("lang_help")
    )
    parser.add_argument(
        "-C", "--core-path",
        help=t("arg_core_path")
    )

    subparsers = parser.add_subparsers(dest="command", help="Available Stratum commands")

    # =========================================================================
    # 1. DATABASE COMMANDS ('stratum db ...')
    # =========================================================================
    db_parser = subparsers.add_parser("db", help=t("cmd_db"))
    db_sub = db_parser.add_subparsers(dest="db_command")

    # stratum db create <org> <service> [-e mongo|postgres|redis] [-p password]
    create_parser = db_sub.add_parser("create", help=t("cmd_db_create"))
    create_parser.add_argument("org", help=t("arg_org"))
    create_parser.add_argument("service", help=t("arg_service"))
    create_parser.add_argument(
        "-e", "--engine",
        default="mongo",
        choices=["mongo", "mongodb", "postgres", "postgresql"],
        help=t("arg_engine")
    )
    create_parser.add_argument("-p", "--password", help=t("arg_password"))

    # stratum db list-engines
    db_sub.add_parser("list-engines", help=t("cmd_db_list"))

    # =========================================================================
    # 2. ROUTE COMMANDS ('stratum route ...')
    # =========================================================================
    route_parser = subparsers.add_parser("route", help=t("cmd_route"))
    route_sub = route_parser.add_subparsers(dest="route_command")

    # stratum route add <org> <service> [target] [-d DOMAIN] [-t TARGET] [--no-ws] [--max-body BODY] [--org-dir DIR] [--no-reload]
    r_add = route_sub.add_parser("add", help=t("cmd_route_add"))
    r_add.add_argument("org", help=t("arg_org"))
    r_add.add_argument("service", help=t("arg_service"))
    r_add.add_argument("target_pos", nargs="?", default=None, help=argparse.SUPPRESS)
    r_add.add_argument("-d", "--domain", help=t("arg_domain"))
    r_add.add_argument("-t", "--target", help=t("arg_target"))
    r_add.add_argument("--no-websocket", action="store_true", help=t("arg_no_websocket"))
    r_add.add_argument("--max-body", default="100M", help=t("arg_max_body"))
    r_add.add_argument("--org-dir", help=t("arg_org_dir"))
    r_add.add_argument("--no-reload", action="store_true", help=t("arg_no_reload"))

    # stratum route list <org> [--org-dir DIR]
    r_list = route_sub.add_parser("list", help=t("cmd_route_list"))
    r_list.add_argument("org", help=t("arg_org"))
    r_list.add_argument("--org-dir", help=t("arg_org_dir"))

    # stratum route remove <org> <service> [--org-dir DIR] [--no-reload]
    r_rm = route_sub.add_parser("remove", help=t("cmd_route_remove"))
    r_rm.add_argument("org", help=t("arg_org"))
    r_rm.add_argument("service", help=t("arg_service"))
    r_rm.add_argument("--org-dir", help=t("arg_org_dir"))
    r_rm.add_argument("--no-reload", action="store_true", help=t("arg_no_reload"))

    # stratum route reload <org> [--org-dir DIR]
    r_rel = route_sub.add_parser("reload", help=t("cmd_route_reload"))
    r_rel.add_argument("org", help=t("arg_org"))
    r_rel.add_argument("--org-dir", help=t("arg_org_dir"))

    # =========================================================================
    # 3. BACKUP COMMANDS ('stratum backup ...')
    # =========================================================================
    bk_parser = subparsers.add_parser("backup", help=t("cmd_bk"))
    bk_parser.add_argument("org", help=t("arg_org"))
    bk_parser.add_argument("service", help=t("arg_service"))
    bk_parser.add_argument(
        "-e", "--engine",
        default="mongo",
        choices=["mongo", "mongodb", "postgres", "postgresql"],
        help=t("arg_engine")
    )
    bk_parser.add_argument("-o", "--output-dir", default=None, help=t("arg_output_dir"))

    # =========================================================================
    # 4. CONFIGURATION COMMANDS ('stratum config ...')
    # =========================================================================
    cfg_parser = subparsers.add_parser("config", help=t("cmd_config"))
    cfg_sub = cfg_parser.add_subparsers(dest="config_command")

    # stratum config show
    cfg_sub.add_parser("show", help=t("cmd_config_show"))

    # stratum config set <key> <value>
    cfg_set = cfg_sub.add_parser("set", help=t("cmd_config_set"))
    cfg_set.add_argument("key", help=t("arg_config_key"))
    cfg_set.add_argument("value", help=t("arg_config_value"))

    # stratum config get <key>
    cfg_get = cfg_sub.add_parser("get", help=t("cmd_config_get"))
    cfg_get.add_argument("key", help=t("arg_config_key"))

    # =========================================================================
    # 5. STATUS & DIAGNOSTICS ('stratum status', 'stratum doctor')
    # =========================================================================
    subparsers.add_parser("status", help=t("cmd_status"))
    subparsers.add_parser("doctor", help=t("cmd_doctor"))

    # =========================================================================
    # 6. CRYPTOGRAPHIC SECRETS & PASSWORDS ('stratum secret')
    # =========================================================================
    sec_parser = subparsers.add_parser("secret", help=t("cmd_secret"))
    sec_parser.add_argument("-l", "--length", type=int, default=32, help=t("arg_secret_length"))
    sec_parser.add_argument("-n", "--count", type=int, default=1, help=t("arg_secret_count"))
    sec_parser.add_argument("-q", "--quiet", action="store_true", help=t("arg_secret_quiet"))
    sec_parser.add_argument("-o", "--offline", action="store_true", help=t("arg_secret_offline"))

    return parser


def main():
    """Main CLI execution router with dynamic language and core-path resolution."""
    # Ensure UTF-8 output streams across platforms (Windows, Linux, macOS)
    if hasattr(sys.stdout, "reconfigure") and sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    # Pre-parse early flags (--lang / -l and --core-path / -C)
    # Note: '-l' is only treated as language if its value is 'en' or 'es', avoiding collision with 'secret -l <length>'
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

    if args.command == "db":
        if args.db_command == "create":
            create_tenant_db(args.org, args.service, args.engine, args.password)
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
                no_reload=args.no_reload
            )
        elif args.route_command == "list":
            list_routes(org=args.org, org_dir=args.org_dir)
        elif args.route_command == "remove":
            remove_route(
                org=args.org,
                service=args.service,
                org_dir=args.org_dir,
                no_reload=args.no_reload
            )
        elif args.route_command == "reload":
            reload_routes(org=args.org, org_dir=args.org_dir)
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
        run_diagnostics()
    elif args.command == "secret":
        generate_secrets_command(length=args.length, count=args.count, quiet=args.quiet, offline=args.offline)


if __name__ == "__main__":
    main()
