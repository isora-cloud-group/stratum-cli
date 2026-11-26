"""
Stratum CLI — Backup Command Controller
=======================================

Educational Overview:
---------------------
In multi-tenant data tier architecture, tenant backups must be completely isolated:
1. Granular Scope: A backup operation must dump ONLY the target tenant's database
   without accessing or locking databases belonging to other tenants.
2. Dynamic Destination: The output directory defaults to a sibling directory
   (`<stratum-core-parent>/stratum-backups`) but allows overrides per command.
3. Path Traversal Defense: Concrete drivers enforce that the final output file
   remains strictly confined within the designated target directory.

Junior Study Note:
  Never run platform-wide database dumps (e.g. pg_dumpall or unauthenticated mongodump)
  for tenant-level operations. Granular tenant dumps prevent noisy-neighbor locking
  and support per-tenant data segregation aligned with GDPR / HIPAA retention practices.
"""

import sys
from pathlib import Path
from typing import Optional
from ..engines import get_engine
from ..core.config import get_backup_dir
from ..core.exceptions import StratumError
from ..core.i18n import t


def backup_tenant_db(org: str, service: str, engine: str, output_dir: Optional[str] = None):
    """
    Executes an isolated tenant database backup.

    Args:
        org (str): Organization identifier.
        service (str): Service name.
        engine (str): Engine type ('mongo', 'postgres').
        output_dir (Optional[str]): Base backup directory. If None, dynamically resolved.
    """
    try:
        dest_path = Path(output_dir).resolve() if output_dir else get_backup_dir()
        dest_path.mkdir(parents=True, exist_ok=True)

        driver = get_engine(engine)
        backup_file = driver.backup(org=org, service=service, output_dir=dest_path)

        size_kb = backup_file.stat().st_size / 1024.0
        print("=" * 80)
        print(t("bk_success_title", engine=driver.engine_name))
        print("=" * 80)
        print(f"  Organization ....... : {org.upper()}")
        print(f"  Service ............ : {service}")
        print(t("bk_artifact", file=backup_file))
        print(t("bk_size", size=f"{size_kb:.2f}"))
        print("=" * 80)

    except StratumError as err:
        print(t("bk_error", err=err.message), file=sys.stderr)
        sys.exit(err.exit_code)
    except Exception as exc:
        print(f"[-] Unexpected Error: {exc}", file=sys.stderr)
        sys.exit(1)
