"""
Stratum CLI - Platform Health & Status Inspector (Dynamic Topology)
===================================================================

Discovers core platform containers, `unique-org` gateway components, sovereign
organization tunnels, `stratum-org` islands (including Valkey 8.1+ and legacy
nominative cache references), and consumer workloads.
"""

import subprocess
import sys
from ..core.docker import is_docker_available, get_container_health
from ..core.i18n import t


BASE_CORE_CONTAINERS = [
    ("DMZ Anchor", "stratum-dmz-anchor"),
    ("Gateway Cloudflared (unique)", "stratum-gateway-cloudflared"),
    ("Gateway NPM Proxy", "stratum-gateway-npm"),
    ("Apps Gatekeeper (unique)", "stratum-apps-gatekeeper"),
    ("Database PostgreSQL", "stratum-database-postgres"),
    ("Database MongoDB", "stratum-database-mongodb"),
    ("Database TCP Proxy", "stratum-database-nginx"),
]


def discover_active_tunnels():
    """Dynamically discovers all active sovereign organization tunnel containers (stratum-tunnel-*)."""
    tunnels = []
    seen = set()
    try:
        res = subprocess.run(
            ["docker", "ps", "-a", "--filter", "name=^/stratum-tunnel-", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            for name in res.stdout.strip().splitlines():
                name = name.strip()
                if name and name not in seen:
                    seen.add(name)
                    org_slug = name.replace("stratum-tunnel-", "", 1)
                    role = f"Sovereign Tunnel ({org_slug.upper()})"
                    tunnels.append((role, name))
    except Exception:
        pass
    return tunnels


def classify_org_container_role(container_name: str) -> str:
    """Classifies a stratum-org-* container into its specific infrastructure role."""
    clean = container_name.strip()
    if clean.startswith("stratum-org-"):
        clean = clean[len("stratum-org-"):]

    suffix_map = [
        ("-nginx", "Org Boundary"),
        ("-valkey", "Org Valkey Cache"),
        ("-redis", "Org Redis Cache"),
        ("-postgres", "Org PostgreSQL"),
        ("-mongodb", "Org MongoDB"),
    ]
    for suffix, label in suffix_map:
        if clean.endswith(suffix):
            org_slug = clean[:-len(suffix)]
            return f"{label} ({org_slug.upper()})" if org_slug else label

    return f"Org Island ({clean.upper()})" if clean else "Org Boundary"


def discover_active_organizations():
    """Dynamically discovers all active Organization Island containers (stratum-org-*)."""
    orgs = []
    seen = set()
    try:
        res = subprocess.run(
            ["docker", "ps", "-a", "--filter", "name=^/stratum-org-", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            for name in res.stdout.strip().splitlines():
                name = name.strip()
                if name and name not in seen:
                    seen.add(name)
                    role = classify_org_container_role(name)
                    orgs.append((role, name))
    except Exception:
        pass
    return orgs


def discover_active_workloads():
    """Dynamically discovers all active consumer workload containers (stratum-app-*)."""
    workloads = []
    seen = set()
    try:
        res = subprocess.run(
            ["docker", "ps", "-a", "--filter", "name=^/stratum-app-", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            for name in res.stdout.strip().splitlines():
                name = name.strip()
                if name and name not in seen and name != "stratum-apps-gatekeeper":
                    seen.add(name)
                    clean = name.replace("stratum-app-", "", 1)
                    parts = clean.split("-")
                    if len(parts) >= 2:
                        org = parts[0].upper()
                        svc = "-".join(parts[1:]).upper()
                        role = f"Workload ({org}/{svc})"
                    else:
                        role = f"Workload ({clean.upper()})"
                    workloads.append((role, name))
    except Exception:
        pass
    return workloads


def show_platform_status():
    """Inspect and report the runtime status of all Stratum-Core components dynamically."""
    if not is_docker_available():
        print("[-] Error: Docker daemon is not available or not running.", file=sys.stderr)
        sys.exit(1)

    print("=" * 80)
    print(t("status_title"))
    print("=" * 80)
    print(f"{t('status_col_role'):<30} | {t('status_col_container'):<34} | {t('status_col_health'):<12}")
    print("-" * 80)

    containers_to_check = (
        list(BASE_CORE_CONTAINERS[:4])
        + discover_active_tunnels()
        + discover_active_organizations()
        + discover_active_workloads()
        + list(BASE_CORE_CONTAINERS[4:])
    )

    for role, container in containers_to_check:
        health = get_container_health(container)
        status_icon = "[+]" if health in ("healthy", "running") else "[-]"
        print(f"{role:<30} | {container:<34} | {status_icon} {health:<8}")

    print(t("platform_footer"))
