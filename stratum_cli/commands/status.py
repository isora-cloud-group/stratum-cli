"""
Stratum CLI - Platform Health, Label Discovery & Subnet Occupancy Inspector
=========================================================================

Discovers core infrastructure containers, decoupled per-org tunnel agents,
universal `stratum-org` routers/Valkey brokers, Tier 3 consumer workloads,
and Docker network `/28` IP occupancy via `stratum.*` labels.
"""

import ipaddress
import json
import subprocess
import sys
from typing import Dict, List, Tuple

from ..core.docker import get_container_health, is_docker_available
from ..core.i18n import t

BASE_CORE_CONTAINERS = [
    ("DMZ Anchor", "stratum-dmz-anchor"),
    ("Gateway Central NPM", "stratum-gateway-npm"),
    ("Database PostgreSQL", "stratum-database-postgres"),
    ("Database MongoDB", "stratum-database-mongodb"),
    ("Database TCP Proxy", "stratum-database-nginx"),
]


def _inspect_containers_by_label(label_filter: str) -> List[Dict]:
    res = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"label={label_filter}", "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return []
    ids = [cid.strip() for cid in res.stdout.splitlines() if cid.strip()]
    if not ids:
        return []
    insp = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True, check=False)
    if insp.returncode != 0 or not insp.stdout.strip():
        return []
    try:
        data = json.loads(insp.stdout)
        return data if isinstance(data, list) else [data]
    except Exception:
        return []


def discover_active_tunnels() -> List[Tuple[str, str]]:
    """Discovers per-org tunnel agents via `stratum.role=tunnel-agent` and `stratum-tunnel-*` fallback."""
    tunnels: List[Tuple[str, str]] = []
    seen = set()
    try:
        for obj in _inspect_containers_by_label("stratum.role=tunnel-agent"):
            name = str(obj.get("Name", "")).lstrip("/").strip()
            labels = ((obj.get("Config", {}) or {}).get("Labels", {}) or {})
            org_slug = str(labels.get("stratum.org", "")).strip() or name.replace("stratum-tunnel-", "", 1)
            if name and name not in seen:
                seen.add(name)
                tunnels.append((f"Org Tunnel ({org_slug.upper()})", name))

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
                    tunnels.append((f"Org Tunnel ({org_slug.upper()})", name))
    except Exception:
        pass
    return tunnels


def classify_org_container_role(container_name: str, role_label: str = "", org_label: str = "") -> str:
    """Classifies a stratum-org-* container into its specific infrastructure role."""
    clean = container_name.strip()
    if role_label == "org-router":
        org_slug = org_label or clean.removeprefix("stratum-org-").removesuffix("-nginx")
        return f"Org Boundary ({org_slug.upper()})"
    if role_label == "org-valkey":
        org_slug = org_label or clean.removeprefix("stratum-org-").removesuffix("-valkey")
        return f"Org Valkey Cache ({org_slug.upper()})"

    if clean.startswith("stratum-org-"):
        clean = clean[len("stratum-org-"):]

    suffix_map = [
        ("-nginx", "Org Boundary"),
        ("-valkey", "Org Valkey Cache"),
        ("-redis", "Org Redis Cache"),
    ]
    for suffix, label in suffix_map:
        if clean.endswith(suffix):
            org_slug = clean[:-len(suffix)]
            return f"{label} ({org_slug.upper()})" if org_slug else label

    return f"Org Island ({clean.upper()})" if clean else "Org Boundary"


def discover_active_organizations() -> List[Tuple[str, str]]:
    """Discovers active Organization Island containers via `stratum.role` labels & `stratum-org-*` names."""
    orgs: List[Tuple[str, str]] = []
    seen = set()
    try:
        for role_filter in ("org-router", "org-valkey"):
            for obj in _inspect_containers_by_label(f"stratum.role={role_filter}"):
                name = str(obj.get("Name", "")).lstrip("/").strip()
                labels = ((obj.get("Config", {}) or {}).get("Labels", {}) or {})
                org_slug = str(labels.get("stratum.org", "")).strip()
                if name and name not in seen:
                    seen.add(name)
                    orgs.append((classify_org_container_role(name, role_filter, org_slug), name))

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
                    orgs.append((classify_org_container_role(name), name))
    except Exception:
        pass
    return orgs


def discover_active_workloads() -> List[Tuple[str, str]]:
    """Discovers active consumer workload containers via `stratum.mode` labels & `stratum-app-*` names."""
    workloads: List[Tuple[str, str]] = []
    seen = set()
    try:
        res_labeled = subprocess.run(
            ["docker", "ps", "-a", "--filter", "label=stratum.role=web", "-q"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res_labeled.returncode == 0 and res_labeled.stdout.strip():
            ids = [x.strip() for x in res_labeled.stdout.splitlines() if x.strip()]
            insp = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True, check=False)
            if insp.returncode == 0 and insp.stdout.strip():
                objs = json.loads(insp.stdout)
                for obj in (objs if isinstance(objs, list) else [objs]):
                    name = str(obj.get("Name", "")).lstrip("/").strip()
                    labels = ((obj.get("Config", {}) or {}).get("Labels", {}) or {})
                    org = str(labels.get("stratum.org", "")).strip() or "LOCAL"
                    mode = str(labels.get("stratum.mode", "")).strip() or "web"
                    if name and name not in seen:
                        seen.add(name)
                        workloads.append((f"Workload ({org.upper()}/{mode})", name))

        res = subprocess.run(
            ["docker", "ps", "-a", "--filter", "name=^/stratum-app-", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            for name in res.stdout.strip().splitlines():
                name = name.strip()
                if name and name not in seen:
                    seen.add(name)
                    clean = name.replace("stratum-app-", "", 1)
                    parts = clean.split("-")
                    if len(parts) >= 2:
                        role = f"Workload ({parts[0].upper()}/{'-'.join(parts[1:]).upper()})"
                    else:
                        role = f"Workload ({clean.upper()})"
                    workloads.append((role, name))
    except Exception:
        pass
    return workloads


def collect_network_occupancy() -> List[Dict[str, str]]:
    """Inspects Stratum Docker networks reporting subnet CIDR and IPv4 occupancy ratio."""
    rows: List[Dict[str, str]] = []
    try:
        res = subprocess.run(
            ["docker", "network", "ls", "--format", "{{.Name}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            return rows
        names = [
            n.strip()
            for n in res.stdout.splitlines()
            if n.strip() and (n.strip().startswith("stratum") or n.strip().endswith("_internal") or n.strip().endswith("_test_local"))
        ]
        if not names:
            return rows
        insp = subprocess.run(["docker", "network", "inspect", *sorted(names)], capture_output=True, text=True, check=False)
        if insp.returncode != 0 or not insp.stdout.strip():
            return rows
        data = json.loads(insp.stdout)
        for net in (data if isinstance(data, list) else [data]):
            net_name = str(net.get("Name", ""))
            labels = net.get("Labels", {}) or {}
            role = str(labels.get("stratum.role", "-"))
            if role == "-" and not net_name.startswith("stratum"):
                continue
            configs = ((net.get("IPAM", {}) or {}).get("Config", []) or [])
            subnet = str(configs[0].get("Subnet", "-")) if configs else "-"
            used = len((net.get("Containers", {}) or {}))
            usable_str = "-"
            pct_str = "-"
            if subnet != "-":
                try:
                    ipnet = ipaddress.ip_network(subnet, strict=False)
                    # Total hosts minus network, broadcast, and Docker gateway (.1)
                    usable = max(1, ipnet.num_addresses - 3)
                    pct = (used / usable) * 100.0
                    usable_str = f"{used}/{usable}"
                    pct_str = f"{pct:.0f}%"
                except ValueError:
                    pass
            rows.append({
                "name": net_name,
                "role": role,
                "subnet": subnet,
                "internal": "yes" if net.get("Internal") else "no",
                "occupancy": usable_str,
                "pct": pct_str,
            })
    except Exception:
        pass
    return rows


def show_platform_status() -> None:
    """Inspect and report runtime health and subnet occupancy across all Stratum tiers."""
    if not is_docker_available():
        print("[-] Error: Docker daemon is not available or not running.", file=sys.stderr)
        sys.exit(1)

    print("=" * 80)
    print(t("status_title"))
    print("=" * 80)
    print(f"{t('status_col_role'):<30} | {t('status_col_container'):<34} | {t('status_col_health'):<12}")
    print("-" * 80)

    containers_to_check = (
        list(BASE_CORE_CONTAINERS[:2])
        + discover_active_tunnels()
        + discover_active_organizations()
        + discover_active_workloads()
        + list(BASE_CORE_CONTAINERS[2:])
    )

    for role, container in containers_to_check:
        health = get_container_health(container)
        status_icon = "[+]" if health in ("healthy", "running") else "[-]"
        print(f"{role:<30} | {container:<34} | {status_icon} {health:<8}")

    net_rows = collect_network_occupancy()
    if net_rows:
        print("-" * 80)
        print(f"{'NETWORK':<28} | {'ROLE':<12} | {'SUBNET':<17} | {'INT':<3} | {'IPs (PCT)':<11}")
        print("-" * 80)
        for row in net_rows:
            occ = f"{row['occupancy']} ({row['pct']})" if row["pct"] != "-" else row["occupancy"]
            print(f"{row['name'][:28]:<28} | {row['role'][:12]:<12} | {row['subnet'][:17]:<17} | {row['internal']:<3} | {occ:<11}")

    print(t("platform_footer"))
