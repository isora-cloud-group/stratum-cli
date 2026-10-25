"""
Stratum CLI — Configuration Subcommand Controller
=================================================

Educational Overview:
---------------------
In enterprise DevOps tooling, managing persistent environment configurations
requires a clean separation of concerns:
1. Standard Configuration Formats: JSON provides human-readable, auditable,
   and zero-dependency storage without requiring SQLite or database engines.
2. Graceful Degraded Mode: If no configuration file exists on host, the CLI dynamically
   operates using zero-config sibling auto-discovery without failing.
3. Precedence Hierarchy: Runtime arguments always take precedence over configuration files,
   which in turn take precedence over environment variables and defaults.

Junior Study Note:
  Never store host-specific paths directly in source code constants. Storing them
  in standard user-space (~/.config/stratum) or system-space (/etc/stratum) configuration
  files enables multiple sysadmins, CI/CD runners, and developers to operate
  independently without merge conflicts on 'git pull'.
"""

import sys
from pathlib import Path
from ..core.config import (
    get_active_config_file,
    get_target_config_file,
    get_backup_dir,
    is_valid_stratum_root,
    load_stratum_config,
    resolve_stratum_root_with_source,
    save_stratum_config,
)
from ..core.i18n import t, get_language, set_language


ALLOWED_KEYS = {
    "core_path": "Absolute path to the Stratum-Core repository root",
    "backup_dir": "Base directory for isolated tenant database backups",
    "default_lang": "Default CLI interface language ('en' or 'es')",
}


def show_configuration():
    """Displays the active configuration parameters and path resolution topology."""
    active_file = get_active_config_file()
    target_file = get_target_config_file()
    config = load_stratum_config()
    root, source = resolve_stratum_root_with_source()
    valid_root = is_valid_stratum_root(root)
    backup_dir = get_backup_dir()

    print("=" * 80)
    print(t("cfg_title"))
    print("=" * 80)
    print(f"  {t('cfg_active_file'):<24} : {active_file if active_file else t('cfg_none_auto')}")
    print(f"  {t('cfg_target_file'):<24} : {target_file}")
    print("-" * 80)
    print(f"  {t('cfg_core_path'):<24} : {root}")
    print(f"  {t('cfg_source'):<24} : {source}")
    print(f"  {t('cfg_core_valid'):<24} : {'[+] Valid' if valid_root else '[-] Invalid (missing dmz/ or database/)'}")
    print(f"  {t('cfg_backup_dir'):<24} : {backup_dir}")
    print(f"  {t('cfg_lang'):<24} : {get_language()} (saved default: {config.get('default_lang', 'not set')})")
    print(t("platform_footer"))


def set_configuration_key(key: str, value: str):
    """
    Persists a configuration parameter into the configuration JSON file.

    Args:
        key (str): Setting name ('core_path', 'backup_dir', 'default_lang').
        value (str): Value to store.
    """
    clean_key = key.strip().lower()
    if clean_key not in ALLOWED_KEYS:
        print(f"[-] Error: Invalid configuration key '{key}'. Allowed keys: {', '.join(ALLOWED_KEYS.keys())}", file=sys.stderr)
        sys.exit(1)

    clean_val = value.strip()

    if clean_key == "core_path":
        target_path = Path(clean_val).resolve()
        if not target_path.exists():
            print(f"[-] Warning: Directory '{target_path}' does not exist on disk.", file=sys.stderr)
        elif not is_valid_stratum_root(target_path):
            print(f"[-] Warning: '{target_path}' is missing 'database/docker-compose.yml' or 'dmz/docker-compose.yml'.", file=sys.stderr)
        clean_val = str(target_path)

    elif clean_key == "backup_dir":
        target_dir = Path(clean_val).resolve()
        clean_val = str(target_dir)

    elif clean_key == "default_lang":
        if clean_val.lower() not in ("en", "es"):
            print("[-] Error: 'default_lang' must be 'en' or 'es'.", file=sys.stderr)
            sys.exit(1)
        clean_val = clean_val.lower()
        set_language(clean_val)

    try:
        dest_file, _ = save_stratum_config({clean_key: clean_val})
        print("=" * 80)
        print(t("cfg_set_success", key=clean_key, value=clean_val, file=dest_file))
        print("=" * 80)
    except PermissionError as pe:
        print(f"[-] Permission Error: Unable to write configuration to '{pe.filename or 'destination file'}'.", file=sys.stderr)
        print("    Tip: Run with sudo or set STRATUM_CONFIG to a user-writable path.", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(f"[-] Error saving configuration: {exc}", file=sys.stderr)
        sys.exit(1)


def get_configuration_key(key: str):
    """Retrieves and prints a single configuration setting."""
    clean_key = key.strip().lower()
    if clean_key not in ALLOWED_KEYS:
        print(f"[-] Error: Invalid key '{key}'. Allowed keys: {', '.join(ALLOWED_KEYS.keys())}", file=sys.stderr)
        sys.exit(1)

    config = load_stratum_config()
    val = config.get(clean_key, "")
    if val:
        print(val)
    else:
        # Fallback to dynamic resolution if not explicitly in config
        if clean_key == "core_path":
            print(resolve_stratum_root_with_source()[0])
        elif clean_key == "backup_dir":
            print(get_backup_dir())
        elif clean_key == "default_lang":
            print(get_language())
