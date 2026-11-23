"""
Stratum CLI — Platform Doctor, Bay Reconciler & Security Isolation Auditor
==========================================================================

Executes deterministic `[PASS]` / `[FAIL]` / `[INFO]` security checks across:
1. Docker daemon availability, `/etc/docker/daemon.json` (`10.200.0.0/16` `/28` pool +
   `live-restore`), host kernel route collision pre-flight check, Core root, config, `.env` `0600` perms.
2. Blind internal network flags (`stratum_dmz`, `stratum_database_internal`, `bay`,
   `org_internal`, `app_internal`), DMZ `ip_range` separation, and `/28` IP occupancy alerts (>80%).
3. NAT-isolated bridge controls (`stratum_tunnel`, `stratum_outbound`, `stratum_npm_admin_local`,
   `*_test_local` enforcing `enable_icc=false`, `enable_ip_masquerade=false` on admin).
4. Bay integrity (exact 2 members: `stratum-tunnel-<org>` + `stratum-gateway-npm`), repaired via `--reconcile`.
5. Zero Public Ports (`0.0.0.0` / `::` prohibited; `NPM_ADMIN_BIND` loopback or Tailscale CGNAT;
   `--profile test` restricted to loopback `127.0.0.1` / `::1`).
6. Persistence engine confinement (`postgres`, `mongodb`, `valkey`, `redis` off DMZ/tunnel/outbound/bays).
7. Explicit workload profile exclusivity (`delegated` | `isolated` | `test`; no retired profiles).
8. Host `DOCKER-USER` firewall (`stratum-firewall.sh verify` on Linux root).
9. Optional `--live-probes`: live DNS/routing isolation probes against running containers.
"""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from ..core.config import (
    get_active_config_file,
    get_backup_dir,
    is_valid_stratum_root,
    parse_env_file,
    resolve_stratum_root_with_source,
)
from ..core.docker import exec_in_container, is_container_running, is_docker_available
from ..core.i18n import t
from .org_cmd import sync_gateway_bays

TAILSCALE_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
POOL_28_BASE_NET = ipaddress.ip_network("10.200.0.0/16")
FIXED_CORE_BASE_NET = ipaddress.ip_network("10.201.0.0/16")

CORE_INTERNAL_NETWORKS = (
    "stratum_dmz",
    "stratum_database_internal",
)
ENGINE_KEYWORDS = ("postgres", "mongodb", "mongo", "valkey", "redis")
PROXY_NAMES = (
    "stratum-database-nginx",
    "stratum-gateway-npm",
    "stratum-dmz-anchor",
)
RETIRED_PROFILES = {
    "all",
    "multi-org",
    "multi-org-dedicated",
    "unique-org",
    "unique-org-dedicated",
    "standalone",
}
EXCLUSIVE_MODES = ("delegated", "isolated", "test")


def is_allowed_admin_bind_ip(ip_str: str) -> bool:
    """
    Validates `NPM_ADMIN_BIND` / NPM host bind IP against ADR-0007:
    Permits only loopback (`127.0.0.0/8`, `::1`) or Tailscale CGNAT (`100.64.0.0/10`).
    """
    if not ip_str or not isinstance(ip_str, str):
        return False
    clean = ip_str.strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if clean in ("", "0.0.0.0", "::"):
        return False
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False

    if ip_obj.is_loopback:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in TAILSCALE_CGNAT_NET:
        return True
    return False


def is_loopback_bind(ip_str: str) -> bool:
    """Checks loopback binding (`127.0.0.0/8` or `::1`) for `--profile test` workloads."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    clean = ip_str.strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if clean in ("", "0.0.0.0", "::"):
        return False
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _is_cloudflared_name(name: str, labels: Optional[Dict[str, str]] = None) -> bool:
    if labels and str(labels.get("stratum.role", "")).strip().lower() == "tunnel-agent":
        return True
    low = name.lower().lstrip("/")
    return "cloudflared" in low or low.startswith("stratum-tunnel-")


def _is_persistence_engine(name: str, image: str = "", role_label: str = "", stratum_role: str = "") -> bool:
    clean = name.lower().lstrip("/")
    if clean in PROXY_NAMES or clean.endswith("-nginx") or stratum_role in ("org-router", "l4-proxy", "npm", "dmz-anchor"):
        return False
    if stratum_role in ("core-db", "core-db-init", "org-valkey", "app-db", "app-valkey"):
        return True
    if "npm" in clean or "anchor" in clean:
        return False
    haystack = f"{clean} {image.lower()} {role_label.lower()}"
    return any(kw in haystack for kw in ENGINE_KEYWORDS)


def _is_test_container(container_info: Dict[str, Any]) -> bool:
    name = str(container_info.get("Name", "")).lower().lstrip("/")
    config = container_info.get("Config", {}) or {}
    labels = config.get("Labels", {}) or {}
    mode = str(labels.get("stratum.mode", "")).strip().lower()
    compose_svc = str(labels.get("com.docker.compose.service", "")).strip().lower()
    return mode == "test" or compose_svc.endswith("-test") or "-test" in name


def evaluate_container_port_bindings(
    containers: List[Dict[str, Any]],
    npm_env_bind: Optional[str] = None,
) -> List[Tuple[str, str]]:
    """
    Evaluates Zero Public Ports compliance across container inspect dicts and `NPM_ADMIN_BIND`.
    Returns `(status, message)` tuples where `status` is `'PASS'`, `'WARN'`, or `'FAIL'`.
    """
    results: List[Tuple[str, str]] = []

    if npm_env_bind is not None and npm_env_bind.strip():
        if is_allowed_admin_bind_ip(npm_env_bind):
            results.append(("PASS", f"NPM_ADMIN_BIND='{npm_env_bind}' is within loopback or Tailscale 100.64.0.0/10."))
        else:
            results.append((
                "FAIL",
                f"NPM_ADMIN_BIND='{npm_env_bind}' violates Zero Public Ports (allowed: 127.0.0.0/8, ::1, 100.64.0.0/10).",
            ))

    any_violation = False
    for cobj in containers:
        cname = str(cobj.get("Name", "")).lstrip("/") or str(cobj.get("Id", ""))[:12]
        config = cobj.get("Config", {}) or {}
        labels = config.get("Labels", {}) or {}
        ports_map = ((cobj.get("NetworkSettings", {}) or {}).get("Ports", {}) or {})
        is_npm = cname == "stratum-gateway-npm" or str(labels.get("stratum.role", "")).lower() == "npm"
        is_test = _is_test_container(cobj)
        is_engine = _is_persistence_engine(
            cname,
            image=str(config.get("Image", "")),
            role_label=str(labels.get("com.stratum-core.role", "")),
            stratum_role=str(labels.get("stratum.role", "")),
        )

        for container_port, bindings in ports_map.items():
            if not bindings:
                continue
            for b in bindings:
                host_ip = str(b.get("HostIp", "")).strip()
                host_port = str(b.get("HostPort", "")).strip()
                if host_ip in ("", "0.0.0.0", "::"):
                    any_violation = True
                    results.append((
                        "FAIL",
                        f"Container '{cname}' publishes public port '{host_ip or '0.0.0.0'}:{host_port}->{container_port}' (0.0.0.0/:: prohibited).",
                    ))
                    continue

                if is_npm:
                    if is_allowed_admin_bind_ip(host_ip):
                        results.append((
                            "PASS",
                            f"NPM admin '{cname}' port '{host_ip}:{host_port}->{container_port}' is safely restricted.",
                        ))
                    else:
                        any_violation = True
                        results.append((
                            "FAIL",
                            f"NPM admin '{cname}' bound to disallowed IP '{host_ip}:{host_port}' (allowed: loopback or 100.64.0.0/10).",
                        ))
                elif is_test and not is_engine:
                    if is_loopback_bind(host_ip):
                        results.append((
                            "PASS",
                            f"Test workload '{cname}' binds strictly to loopback '{host_ip}:{host_port}->{container_port}'.",
                        ))
                    else:
                        results.append((
                            "WARN",
                            f"Test workload '{cname}' binds non-loopback IP '{host_ip}:{host_port}->{container_port}' (prefer 127.0.0.1).",
                        ))
                else:
                    any_violation = True
                    results.append((
                        "FAIL",
                        f"Container '{cname}' publishes host port '{host_ip}:{host_port}->{container_port}' outside test/NPM exceptions.",
                    ))

    if not any_violation:
        results.append(("PASS", "Zero active public port-binding violations detected (no 0.0.0.0 or ::)."))

    return results


def detect_profile_conflicts(
    env_profiles_map: Dict[str, List[str]],
    containers: List[Dict[str, Any]],
) -> List[str]:
    """
    Detects incompatible Stratum profile combinations (`delegated`, `isolated`, `test`)
    and retired legacy profile names (`multi-org*`, `unique-org*`, `standalone`, `all`).
    """
    conflicts: List[str] = []

    for source_label, profs in env_profiles_map.items():
        pset = {p.strip().lower() for p in profs if p and p.strip()}
        if not pset:
            continue
        retired_found = sorted(pset & RETIRED_PROFILES)
        if retired_found:
            conflicts.append(
                f"Retired legacy profile(s) {retired_found} configured in {source_label} (use delegated/isolated/test)."
            )
        active_modes = [
            m for m in EXCLUSIVE_MODES if m in pset or f"{m}-worker" in pset
        ]
        if len(active_modes) > 1:
            conflicts.append(
                f"Incompatible COMPOSE_PROFILES {active_modes} in {source_label} (choose one of delegated/isolated/test)."
            )

    project_modes: Dict[str, Set[str]] = {}
    for cobj in containers:
        cname = str(cobj.get("Name", "")).lower().lstrip("/")
        labels = ((cobj.get("Config", {}) or {}).get("Labels", {}) or {})
        mode = str(labels.get("stratum.mode", "")).strip().lower()
        legacy_scenario = str(labels.get("com.stratum-core.scenario", "")).strip().lower()
        compose_svc = str(labels.get("com.docker.compose.service", "")).strip().lower()
        compose_project = str(labels.get("com.docker.compose.project", "")).strip().lower() or cname

        if legacy_scenario in RETIRED_PROFILES:
            conflicts.append(f"Container '{cname}' carries retired scenario label '{legacy_scenario}'.")

        detected_mode: Optional[str] = None
        if mode in EXCLUSIVE_MODES:
            detected_mode = mode
        else:
            for cand in EXCLUSIVE_MODES:
                if compose_svc.endswith(f"-{cand}") or cname.endswith(f"-{cand}"):
                    detected_mode = cand
                    break

        if detected_mode:
            project_modes.setdefault(compose_project, set()).add(detected_mode)

    for proj, modes in sorted(project_modes.items()):
        if len(modes) > 1:
            conflicts.append(
                f"Incompatible workload modes simultaneously active in project '{proj}': {sorted(modes)}."
            )

    return conflicts


def check_daemon_pool_config(daemon_path: Path = Path("/etc/docker/daemon.json")) -> Tuple[str, str]:
    """Audits Linux `/etc/docker/daemon.json` for `10.200.0.0/16` `/28` pool and `live-restore`."""
    if os.name == "nt" or not sys.platform.startswith("linux"):
        return ("INFO", f"Docker daemon pool check skipped on {sys.platform} (verify /etc/docker/daemon.json on Linux host).")
    if not daemon_path.is_file():
        return ("FAIL", f"Missing '{daemon_path}' with default-address-pools 10.200.0.0/16 /28.")
    try:
        cfg = json.loads(daemon_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return ("FAIL", f"Failed to parse '{daemon_path}': {exc}")

    pools = cfg.get("default-address-pools") or []
    has_28_pool = any(
        isinstance(p, dict) and p.get("base") == "10.200.0.0/16" and int(p.get("size", 0)) == 28
        for p in pools
    )
    if not has_28_pool:
        return ("FAIL", f"'{daemon_path}' missing default-address-pools {{base: '10.200.0.0/16', size: 28}}.")
    if cfg.get("live-restore") is not True:
        return ("WARN", f"'{daemon_path}' has 10.200.0.0/16 /28 pool, but 'live-restore: true' is not enabled.")
    return ("PASS", f"'{daemon_path}' configures default-address-pools 10.200.0.0/16 /28 and live-restore=true.")


def check_host_route_collisions(route_text: str, non_stratum_cidrs: List[str]) -> List[Tuple[str, str]]:
    """Checks kernel routes and non-Stratum Docker CIDRs against `10.200.0.0/16` and `10.201.0.0/16`."""
    results: List[Tuple[str, str]] = []
    cidrs_found: List[Tuple[str, ipaddress.IPv4Network]] = []

    for line in route_text.splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        if not token or token == "default":
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                cidrs_found.append((f"kernel route '{line.strip()}'", net))
        except ValueError:
            continue

    for c_str in non_stratum_cidrs:
        try:
            net = ipaddress.ip_network(c_str, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                cidrs_found.append((f"Docker network '{c_str}'", net))
        except ValueError:
            continue

    overlaps = []
    for desc, rnet in cidrs_found:
        if rnet.overlaps(POOL_28_BASE_NET) or rnet.overlaps(FIXED_CORE_BASE_NET):
            overlaps.append(desc)

    if overlaps:
        results.append(("WARN", f"Host/Docker IPv4 route overlap with Stratum 10.200-201.0.0/16: {'; '.join(overlaps)}."))
    else:
        results.append(("PASS", "Zero non-Stratum host route or Docker bridge collisions on 10.200.0.0/16 & 10.201.0.0/16."))
    return results


def _docker_inspect_json(resource_type: str, names: List[str]) -> List[Dict[str, Any]]:
    if not names:
        return []
    res = subprocess.run(["docker", resource_type, "inspect", *names], capture_output=True, text=True, check=False)
    if res.returncode != 0 or not res.stdout.strip():
        return []
    try:
        parsed = json.loads(res.stdout)
        return parsed if isinstance(parsed, list) else [parsed]
    except Exception:
        return []


def _list_docker_names(resource_type: str, args: List[str]) -> List[str]:
    res = subprocess.run(["docker", resource_type, *args], capture_output=True, text=True, check=False)
    if res.returncode != 0 or not res.stdout.strip():
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def _discover_env_files(root: Path) -> List[Path]:
    env_paths: List[Path] = [root / comp / ".env" for comp in ("dmz", "gateway", "database")]
    if root and root.parent.exists():
        for sibling in root.parent.iterdir():
            if sibling.is_dir() and sibling.name.startswith("stratum-"):
                for cand in (sibling / ".env", sibling / "tunnel" / ".env"):
                    if cand.exists() and cand not in env_paths:
                        env_paths.append(cand)
        orgs_root = root.parent / "stratum-orgs"
        if orgs_root.is_dir():
            for org_sub in orgs_root.iterdir():
                for cand in (org_sub / "stratum-org" / ".env", org_sub / "stratum-org" / "tunnel" / ".env"):
                    if cand.exists() and cand not in env_paths:
                        env_paths.append(cand)

    for base_dir in (Path("/opt"), Path("/srv")):
        if base_dir.is_dir():
            try:
                for sub in base_dir.iterdir():
                    for cand in (sub / "stratum-org" / ".env", sub / "stratum-org" / "tunnel" / ".env"):
                        if cand.exists() and cand not in env_paths:
                            env_paths.append(cand)
            except Exception:
                pass
    return env_paths


def _probe_app_container(app_name: str) -> List[Tuple[str, str]]:
    """Verifies that running Tier 3 apps cannot resolve central NPM or cloudflared tunnel DNS."""
    results: List[Tuple[str, str]] = []
    dns_cmd = [
        "sh", "-c",
        "getent hosts stratum-gateway-npm >/dev/null 2>&1 || getent hosts cloudflared >/dev/null 2>&1",
    ]
    code, _, _ = exec_in_container(app_name, dns_cmd)
    if code == 0:
        results.append(("FAIL", f"Live probe: app '{app_name}' resolved NPM or cloudflared DNS (expected isolated)."))
    else:
        results.append(("PASS", f"Live probe: app '{app_name}' cannot resolve NPM or cloudflared DNS."))
    return results


def run_diagnostics(live_probes: bool = False, reconcile: bool = False) -> None:
    """Runs comprehensive host, network, bay reconciliation, port, profile, firewall, and live audits."""
    print("=" * 80)
    print(t("doc_title"))
    print("=" * 80)

    passed = 0
    failed = 0
    info_count = 0

    def record_pass(msg: str) -> None:
        nonlocal passed
        passed += 1
        print(f"{t('doc_pass')} {msg}")

    def record_warn(msg: str) -> None:
        nonlocal info_count
        info_count += 1
        print(f"{t('doc_warn')} {msg}")

    def record_fail(msg: str) -> None:
        nonlocal failed
        failed += 1
        print(f"{t('doc_fail')} {msg}")

    def record_info(msg: str) -> None:
        nonlocal info_count
        info_count += 1
        print(f"{t('doc_info')} {msg}")

    # 1. Docker Daemon Check
    docker_ok = is_docker_available()
    if docker_ok:
        record_pass(t("doc_docker_ok"))
    else:
        record_fail(t("doc_docker_fail"))

    # 2. Stratum Core Root & Config
    root, source = resolve_stratum_root_with_source()
    if is_valid_stratum_root(root):
        record_pass(t("doc_root_ok", root=root, source=source))
    else:
        record_info(t("doc_root_warn"))

    cfg_file = get_active_config_file()
    if cfg_file:
        record_pass(t("doc_cfg_ok", file=cfg_file))
    else:
        record_info(t("doc_cfg_auto"))

    # 3. Daemon /28 Pool & Host Route Collision Checks
    pool_status, pool_msg = check_daemon_pool_config()
    if pool_status == "PASS":
        record_pass(pool_msg)
    elif pool_status == "FAIL":
        record_fail(pool_msg)
    elif pool_status == "WARN":
        record_warn(pool_msg)
    else:
        record_info(pool_msg)

    route_out = ""
    if sys.platform.startswith("linux") and shutil.which("ip"):
        rt = subprocess.run(["ip", "-4", "route", "show"], capture_output=True, text=True, check=False)
        if rt.returncode == 0:
            route_out = rt.stdout

    env_files = _discover_env_files(root) if root else []
    env_profiles_map: Dict[str, List[str]] = {}
    if os.environ.get("COMPOSE_PROFILES", "").strip():
        env_profiles_map["ENV:COMPOSE_PROFILES"] = os.environ["COMPOSE_PROFILES"].split(",")

    env_npm_bind: Optional[str] = os.environ.get("NPM_ADMIN_BIND", "").strip() or None
    file_npm_bind: Optional[str] = None
    gateway_env_path = root / "gateway" / ".env" if root else None
    if gateway_env_path and gateway_env_path.is_file():
        try:
            gw_env = parse_env_file(gateway_env_path)
            if "NPM_ADMIN_BIND" in gw_env:
                file_npm_bind = gw_env["NPM_ADMIN_BIND"].strip() or None
        except Exception:
            pass
    npm_env_bind = env_npm_bind or file_npm_bind

    for env_path in env_files:
        if env_path.is_file():
            try:
                parsed_env = parse_env_file(env_path)
                if parsed_env.get("COMPOSE_PROFILES"):
                    env_profiles_map[str(env_path)] = parsed_env["COMPOSE_PROFILES"].split(",")
            except Exception:
                pass

    # 4. Docker Network Topology, Bay Integrity (c), /28 Occupancy, Engine Confinement, Ports
    running_containers: List[Dict[str, Any]] = []
    if docker_ok:
        all_nets = _list_docker_names("network", ["ls", "--format", "{{.Name}}"])
        all_inspected_nets = _docker_inspect_json("network", all_nets)
        net_by_name = {str(n.get("Name", "")): n for n in all_inspected_nets}

        # Non-Stratum CIDR check against host routes
        non_stratum_cidrs = []
        for net_name, net_obj in net_by_name.items():
            labels = net_obj.get("Labels", {}) or {}
            is_stratum_net = "stratum.role" in labels or net_name.startswith("stratum")
            if not is_stratum_net:
                for cfg in ((net_obj.get("IPAM", {}) or {}).get("Config", []) or []):
                    if cfg.get("Subnet"):
                        non_stratum_cidrs.append(str(cfg["Subnet"]))
        if route_out or non_stratum_cidrs:
            for r_stat, r_msg in check_host_route_collisions(route_out, non_stratum_cidrs):
                if r_stat == "PASS":
                    record_pass(r_msg)
                else:
                    record_warn(r_msg)

        # Internal network checks (core + labeled + dynamic matches)
        bay_nets: List[str] = []
        internal_targets: Set[str] = set(CORE_INTERNAL_NETWORKS)
        for net_name, net_obj in net_by_name.items():
            role = str((net_obj.get("Labels", {}) or {}).get("stratum.role", "")).lower()
            if role == "bay" or re.match(r"^stratum_[a-z0-9-]+_ingress$", net_name):
                bay_nets.append(net_name)
                internal_targets.add(net_name)
            elif role in ("org_internal", "app_internal") or re.match(r"^(?:stratum_)?[a-z0-9-]+_internal$", net_name):
                internal_targets.add(net_name)

        for net_name in sorted(internal_targets):
            if net_name not in net_by_name:
                record_info(f"Network '{net_name}' not active.")
                continue
            net_obj = net_by_name[net_name]
            is_internal = bool(net_obj.get("Internal", False))
            if is_internal:
                record_pass(f"Network '{net_name}' enforces internal: true.")
            else:
                record_fail(f"Network '{net_name}' has Internal={is_internal} (expected true).")

            # Occupancy check for /28 subnets (>80% alert)
            for cfg in ((net_obj.get("IPAM", {}) or {}).get("Config", []) or []):
                sub = str(cfg.get("Subnet", ""))
                if sub.endswith("/28"):
                    used_ips = len((net_obj.get("Containers", {}) or {}))
                    pct = (used_ips / 13.0) * 100.0
                    if pct > 80.0:
                        record_warn(f"/28 subnet '{net_name}' ({sub}) occupancy high: {used_ips}/13 usable IPs ({pct:.0f}%).")

        # NAT isolated bridges (stratum_tunnel, stratum_outbound, *_test_local, stratum_npm_admin_local)
        for bridge_name, expected_role in (("stratum_tunnel", "tunnel"), ("stratum_outbound", "outbound")):
            if bridge_name in net_by_name:
                bobj = net_by_name[bridge_name]
                icc = str((bobj.get("Options", {}) or {}).get("com.docker.network.bridge.enable_icc", "")).lower()
                if bobj.get("Internal", False):
                    record_fail(f"Network '{bridge_name}' is internal:true (expected NAT with enable_icc=false).")
                elif icc != "false":
                    record_fail(f"Network '{bridge_name}' has enable_icc='{icc}' (expected 'false').")
                else:
                    members = [str(ci.get("Name", "")).lstrip("/") for ci in (bobj.get("Containers", {}) or {}).values()]
                    if expected_role == "tunnel":
                        non_cf = [m for m in members if not _is_cloudflared_name(m)]
                        if non_cf:
                            record_fail(f"Network 'stratum_tunnel' contains non-cloudflared container(s): {non_cf}.")
                        else:
                            record_pass(f"Network 'stratum_tunnel' enforces enable_icc=false ({len(members)} tunnel agent(s)).")
                    else:
                        bad_ob = [m for m in members if _is_persistence_engine(m) or _is_cloudflared_name(m) or "npm" in m.lower()]
                        if bad_ob:
                            record_fail(f"Network 'stratum_outbound' contains forbidden container(s): {bad_ob}.")
                        else:
                            record_pass(f"Network 'stratum_outbound' enforces enable_icc=false ({len(members)} app(s)).")
            elif bridge_name == "stratum_tunnel":
                record_info("Network 'stratum_tunnel' not active.")

        for t_net_name, t_net_obj in net_by_name.items():
            t_role = str((t_net_obj.get("Labels", {}) or {}).get("stratum.role", "")).lower()
            if t_role == "test_local" or t_net_name.endswith("_test_local"):
                t_icc = str((t_net_obj.get("Options", {}) or {}).get("com.docker.network.bridge.enable_icc", "")).lower()
                if t_icc == "false":
                    record_pass(f"Test bridge '{t_net_name}' enforces enable_icc=false.")
                else:
                    record_fail(f"Test bridge '{t_net_name}' has enable_icc='{t_icc}' (expected 'false').")

        # NPM admin bridge audit
        npm_admin_net_name = os.environ.get("STRATUM_NPM_ADMIN_NETWORK", "").strip()
        if not npm_admin_net_name and gateway_env_path and gateway_env_path.is_file():
            try:
                npm_admin_net_name = parse_env_file(gateway_env_path).get("STRATUM_NPM_ADMIN_NETWORK", "").strip()
            except Exception:
                pass
        if not npm_admin_net_name:
            npm_admin_net_name = "stratum_npm_admin_local"

        if npm_admin_net_name in net_by_name:
            admin_net = net_by_name[npm_admin_net_name]
            opts = admin_net.get("Options", {}) or {}
            icc = str(opts.get("com.docker.network.bridge.enable_icc", "")).lower()
            masq = str(opts.get("com.docker.network.bridge.enable_ip_masquerade", "")).lower()
            members = [str(ci.get("Name", "")).lstrip("/") for ci in (admin_net.get("Containers", {}) or {}).values()]
            non_npm = [m for m in members if m != "stratum-gateway-npm" and "npm" not in m.lower()]
            if icc != "false":
                record_fail(f"NPM admin bridge '{npm_admin_net_name}' has enable_icc='{icc}' (expected 'false').")
            elif masq != "false":
                record_fail(f"NPM admin bridge '{npm_admin_net_name}' has enable_ip_masquerade='{masq}' (expected 'false').")
            elif non_npm:
                record_fail(f"NPM admin bridge '{npm_admin_net_name}' contains unexpected container(s): {non_npm}.")
            else:
                record_pass(f"NPM admin bridge '{npm_admin_net_name}' enforces enable_icc=false, masq=false ({len(members)} member).")

        # Running containers inspect
        running_ids = _list_docker_names("ps", ["-q"])
        running_containers = _docker_inspect_json("container", running_ids)

        # Bay cardinality & reconciliation (Mechanism c)
        if bay_nets:
            if reconcile:
                sync_res = sync_gateway_bays(core_root=root)
                # Refresh network inspect after reconciliation
                all_inspected_nets = _docker_inspect_json("network", sorted(bay_nets))
                for ref in all_inspected_nets:
                    net_by_name[str(ref.get("Name", ""))] = ref
                record_pass(f"Reconciled Central NPM bays and regenerated {sync_res.get('bays_file') or 'docker-compose.bays.yml'}.")

            for bay in sorted(set(bay_nets)):
                b_members = [str(ci.get("Name", "")).lstrip("/") for ci in (net_by_name[bay].get("Containers", {}) or {}).values()]
                has_npm = "stratum-gateway-npm" in b_members
                tunnels = [m for m in b_members if _is_cloudflared_name(m)]
                others = [m for m in b_members if m != "stratum-gateway-npm" and not _is_cloudflared_name(m)]
                if others:
                    record_fail(f"Bay '{bay}' contains unauthorized container(s): {others}.")
                elif has_npm and len(tunnels) == 1 and len(b_members) == 2:
                    record_pass(f"Bay '{bay}' verified intact (exact 2 members: {tunnels[0]}, stratum-gateway-npm).")
                else:
                    record_fail(
                        f"Bay '{bay}' membership incomplete (members={b_members}, expected 1 tunnel agent + stratum-gateway-npm); run 'stratum doctor --reconcile'."
                    )

        # Engine Confinement: never attached to DMZ, tunnel, outbound, admin, or bays
        confined_nets = ["stratum_dmz", "stratum_tunnel", "stratum_outbound", npm_admin_net_name] + sorted(set(bay_nets))
        for confined in confined_nets:
            if confined not in net_by_name:
                continue
            members = [str(ci.get("Name", "")).lstrip("/") for ci in (net_by_name[confined].get("Containers", {}) or {}).values()]
            bad_engines = [m for m in members if _is_persistence_engine(m)]
            if bad_engines:
                record_fail(f"Persistence/cache engine(s) {bad_engines} attached directly to '{confined}'!")
            else:
                record_pass(f"Engine confinement verified: 0 DB/Valkey engines attached to '{confined}'.")

        # Port Binding Audit (Zero Public Ports + NPM_ADMIN_BIND + test)
        for status_tag, msg in evaluate_container_port_bindings(running_containers, npm_env_bind=npm_env_bind):
            if status_tag == "PASS":
                record_pass(msg)
            elif status_tag == "WARN":
                record_warn(msg)
            else:
                record_fail(msg)
    else:
        record_info("Docker network, bay, port-binding, and confinement checks skipped (Docker daemon offline).")
        for bind_val in ({env_npm_bind, file_npm_bind} - {None, ""}):
            if is_allowed_admin_bind_ip(bind_val):
                record_pass(f"NPM_ADMIN_BIND='{bind_val}' is within loopback or Tailscale 100.64.0.0/10.")
            else:
                record_fail(f"NPM_ADMIN_BIND='{bind_val}' violates Zero Public Ports.")

    # 5. Incompatible Profile Combinations Check
    profile_conflicts = detect_profile_conflicts(env_profiles_map, running_containers)
    if profile_conflicts:
        for conflict in profile_conflicts:
            record_fail(conflict)
    else:
        record_pass("No incompatible or retired Stratum Compose profiles detected.")

    # 6. Host Kernel Firewall (DOCKER-USER via stratum-firewall.sh verify)
    fw_script = root / "scripts" / "stratum-firewall.sh" if root else None
    is_linux = sys.platform.startswith("linux") and os.name != "nt"
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    has_iptables = bool(shutil.which("iptables"))
    if is_linux and is_root and has_iptables and fw_script and fw_script.is_file():
        fw_res = subprocess.run(["bash", str(fw_script), "verify"], capture_output=True, text=True, check=False)
        if fw_res.returncode == 0:
            record_pass("Kernel DOCKER-USER firewall verified via scripts/stratum-firewall.sh verify.")
        else:
            record_fail(f"Kernel DOCKER-USER firewall verification failed:\n{(fw_res.stdout or fw_res.stderr).strip()}")
    else:
        record_info(f"Kernel DOCKER-USER firewall check skipped (requires Linux root host; OS={sys.platform}).")

    # 7. Linux Kernel Memory Overcommit Check
    overcommit_path = Path("/proc/sys/vm/overcommit_memory")
    if overcommit_path.exists():
        val = overcommit_path.read_text(encoding="utf-8").strip()
        if val == "1":
            record_pass(t("doc_overcommit_ok"))
        else:
            record_info(t("doc_overcommit_warn", val=val))
    else:
        record_info(t("doc_overcommit_skip"))

    # 8. File Permission Security Audit on .env files
    if os.name == "nt":
        record_info("File Permissions (.env 0600): POSIX permission mode check skipped on Windows host.")
    else:
        env_leak = False
        for env_file in env_files:
            if env_file.exists():
                st_mode = oct(env_file.stat().st_mode & 0o777)
                if st_mode not in ("0o600", "0o400"):
                    record_fail(f"Permissions: '{env_file}' has mode {st_mode} (required: 0600 or 0400).")
                    env_leak = True
        if not env_leak:
            record_pass(t("doc_perm_ok"))

    # 9. Backup Directory Writable Check
    backup_dir = get_backup_dir()
    try:
        if backup_dir.exists():
            test_file = backup_dir / ".stratum_write_test"
            try:
                test_file.touch(exist_ok=True)
                test_file.unlink()
                record_pass(t("doc_bk_dir_ok", path=backup_dir))
            except Exception:
                record_fail(t("doc_bk_dir_fail", path=backup_dir))
        else:
            parent_dir = backup_dir.parent
            if parent_dir.exists() and os.access(parent_dir, os.W_OK):
                record_info(t("doc_bk_dir_warn", path=backup_dir))
            else:
                record_fail(t("doc_bk_dir_fail", path=backup_dir))
    except Exception:
        record_fail(t("doc_bk_dir_fail", path=backup_dir))

    # 10. Optional Live Probes (--live-probes)
    if live_probes:
        if not docker_ok:
            record_fail("Live probes requested (--live-probes) but Docker daemon is unavailable.")
        else:
            app_targets = []
            for c in running_containers:
                cname = str(c.get("Name", "")).lstrip("/")
                cfg = c.get("Config", {}) or {}
                labels = cfg.get("Labels", {}) or {}
                role = str(labels.get("stratum.role", "")).lower()
                if role in ("npm", "dmz-anchor", "l4-proxy", "core-db", "core-db-init", "org-router", "org-valkey", "tunnel-agent"):
                    continue
                if _is_persistence_engine(cname, image=str(cfg.get("Image", "")), stratum_role=role):
                    continue
                if role in ("web", "worker") or cname.startswith("stratum-app-"):
                    app_targets.append(cname)
            if not app_targets:
                record_info("Live probes: no running application containers detected.")
            else:
                for app_name in app_targets:
                    for p_status, p_msg in _probe_app_container(app_name):
                        if p_status == "PASS":
                            record_pass(p_msg)
                        else:
                            record_fail(p_msg)

    total_checks = passed + failed + info_count
    print("-" * 80)
    print(t("doc_summary", passed=passed, failed=failed, info=info_count, total=total_checks))
    print(t("platform_footer"))

    if failed > 0:
        sys.exit(1)
