"""
Stratum CLI — Platform Doctor & Diagnostics (Security & Path Audit)
===================================================================

Educational Architecture:
--------------------------
Healthcheck and platform diagnostic tools ("doctor" commands) act as defensive
pre-flight checkers. Instead of letting downstream operations crash with opaque
network or permission errors, the doctor runs proactive sanity assertions:
1. Process Daemon Liveness: Verifies container runtime responsiveness.
2. Structure Integrity: Validates deployment manifest presence.
3. Least-Privilege Permissions: Verifies that secrets (.env) are restricted to 0600.
4. Storage Access: Probes filesystem write permissions prior to runtime failures.

Junior Study Note:
  Proactive diagnostic checks drastically reduce Mean Time to Resolution (MTTR)
  in distributed systems by surfacing root-cause misconfigurations before users
  encounter cryptic runtime exceptions.
"""

import os
import subprocess
from pathlib import Path
from ..core.config import (
    get_active_config_file,
    get_backup_dir,
    is_valid_stratum_root,
    resolve_stratum_root_with_source,
)
from ..core.docker import is_docker_available
from ..core.i18n import t


def run_diagnostics():
    """Runs a complete diagnostic check of host system, kernel, paths, and Docker platform."""
    print("=" * 80)
    print(t("doc_title"))
    print("=" * 80)

    checks_passed = 0
    total_checks = 0

    # 1. Docker Daemon Check
    total_checks += 1
    docker_ok = is_docker_available()
    if docker_ok:
        print(f"{t('doc_pass')} {t('doc_docker_ok')}")
        checks_passed += 1
    else:
        print(f"{t('doc_fail')} {t('doc_docker_fail')}")

    # 2. Stratum Core Root Directory Check
    total_checks += 1
    root, source = resolve_stratum_root_with_source()
    if is_valid_stratum_root(root):
        print(f"{t('doc_pass')} {t('doc_root_ok', root=root, source=source)}")
        checks_passed += 1
    else:
        print(f"{t('doc_warn')} {t('doc_root_warn')}")

    # 3. Persistent Configuration Check
    total_checks += 1
    cfg_file = get_active_config_file()
    if cfg_file:
        print(f"{t('doc_pass')} {t('doc_cfg_ok', file=cfg_file)}")
        checks_passed += 1
    else:
        print(f"{t('doc_info')} {t('doc_cfg_auto')}")
        checks_passed += 1

    # 4. Stratum DMZ Network Check
    total_checks += 1
    if docker_ok:
        try:
            res = subprocess.run(
                ["docker", "network", "inspect", "stratum_dmz"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False
            )
            if res.returncode == 0:
                print(f"{t('doc_pass')} {t('doc_dmz_ok')}")
                checks_passed += 1
            else:
                print(f"{t('doc_warn')} {t('doc_dmz_warn')}")
        except Exception:
            print(f"{t('doc_fail')} {t('doc_dmz_fail')}")
    else:
        print(f"{t('doc_warn')} {t('doc_dmz_warn')}")

    # 4b. Stratum Database Internal Isolated Network Check
    total_checks += 1
    if docker_ok:
        try:
            res = subprocess.run(
                ["docker", "network", "inspect", "stratum_database_internal"],
                capture_output=True,
                text=True,
                check=False
            )
            if res.returncode == 0:
                if '"Internal": true' in res.stdout:
                    print(f"{t('doc_pass')} Stratum Database Internal Isolated Network verified (internal: true).")
                    checks_passed += 1
                else:
                    print(f"{t('doc_warn')} Warning: stratum_database_internal is active but 'internal: true' flag is missing!")
            else:
                print(f"{t('doc_info')} Database internal isolated network offline (checked upon database deployment).")
                checks_passed += 1
        except Exception:
            print(f"{t('doc_info')} Database internal network inspect skipped.")
            checks_passed += 1
    else:
        print(f"{t('doc_info')} Database internal network inspect skipped.")
        checks_passed += 1

    # 5. Linux Kernel Memory Overcommit Check (High-throughput RAM workload optimization)
    total_checks += 1
    overcommit_path = Path("/proc/sys/vm/overcommit_memory")
    if overcommit_path.exists():
        val = overcommit_path.read_text().strip()
        if val == "1":
            print(f"{t('doc_pass')} {t('doc_overcommit_ok')}")
            checks_passed += 1
        else:
            print(f"{t('doc_warn')} {t('doc_overcommit_warn', val=val)}")
    else:
        print(f"{t('doc_info')} {t('doc_overcommit_skip')}")
        checks_passed += 1

    # 6. File Permission Security Audit on .env files (Core + Organization Islands)
    total_checks += 1
    env_leak = False
    env_paths = [root / comp / ".env" for comp in ["dmz", "gateway", "database"]]
    
    # Proactively discover sibling organization island and workload .env files
    if root and root.parent.exists():
        for sibling in root.parent.iterdir():
            if sibling.is_dir() and (sibling.name.startswith("stratum-") or sibling.name.endswith("-stratum")):
                candidate = sibling / ".env"
                if candidate.exists() and candidate not in env_paths:
                    env_paths.append(candidate)

    for env_file in env_paths:
        if env_file.exists():
            st_mode = oct(env_file.stat().st_mode & 0o777)
            if os.name != "nt" and st_mode not in ("0o600", "0o400"):
                print(f"{t('doc_warn')} {t('doc_perm_warn', file=env_file, mode=st_mode)}")
                env_leak = True

    if not env_leak:
        print(f"{t('doc_pass')} {t('doc_perm_ok')}")
        checks_passed += 1

    # 7. Backup Directory Writable Check
    total_checks += 1
    backup_dir = get_backup_dir()
    try:
        if backup_dir.exists():
            # Test write access
            test_file = backup_dir / ".stratum_write_test"
            try:
                test_file.touch(exist_ok=True)
                test_file.unlink()
                print(f"{t('doc_pass')} {t('doc_bk_dir_ok', path=backup_dir)}")
                checks_passed += 1
            except Exception:
                print(f"{t('doc_fail')} {t('doc_bk_dir_fail', path=backup_dir)}")
        else:
            # Check if parent is writable
            parent_dir = backup_dir.parent
            if parent_dir.exists() and os.access(parent_dir, os.W_OK):
                print(f"{t('doc_pass')} {t('doc_bk_dir_warn', path=backup_dir)}")
                checks_passed += 1
            else:
                print(f"{t('doc_warn')} {t('doc_bk_dir_warn', path=backup_dir)}")
                checks_passed += 1
    except Exception:
        print(f"{t('doc_warn')} {t('doc_bk_dir_warn', path=backup_dir)}")
        checks_passed += 1

    print("-" * 80)
    print(t("doc_summary", passed=checks_passed, total=total_checks))
    print(t("platform_footer"))
