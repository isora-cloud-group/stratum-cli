"""
Stratum CLI — Platform Doctor & Security Isolation Auditor
==========================================================

Executes deterministic `[PASS]` / `[FAIL]` / `[INFO]` security checks across:
1. Docker daemon availability, Core root, config, kernel overcommit, `.env` `0600` perms, backup dir.
2. Network isolation (`internal: true` on blind bridges, `enable_icc=false` and cardinality
   on `stratum_egress` and `stratum_gateway_internal`, `stratum_outbound` hygiene).
3. Zero Public Ports (`0.0.0.0` / `::` prohibited; `NPM_ADMIN_BIND` restricted to loopback
   or Tailscale CGNAT `100.64.0.0/10`; app host bindings permitted only on `127.0.0.1` under `standalone`).
4. Persistence engine confinement (`postgres`, `mongodb`, `valkey`, `redis` never on DMZ/apps).
5. Incompatible profile combinations (`COMPOSE_PROFILES` and simultaneously active containers).
6. Host `DOCKER-USER` firewall (`stratum-firewall.sh verify` on Linux hosts with `iptables`).
7. Optional `--live-probes`: DNS isolation of `cloudflared` and `stratum-apps-gatekeeper` 403/400 barrier.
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


TAILSCALE_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
CORE_INTERNAL_NETWORKS = (
    "stratum_dmz",
    "stratum_database_internal",
    "stratum_gateway_internal",
    "stratum_applications",
)
ENGINE_KEYWORDS = ("postgres", "mongodb", "mongo", "valkey", "redis")
PROXY_NAMES = (
    "stratum-database-nginx",
    "stratum-apps-gatekeeper",
    "stratum-gateway-npm",
    "stratum-dmz-anchor",
)


def is_allowed_admin_bind_ip(ip_str: str) -> bool:
    """
    Validates `NPM_ADMIN_BIND` / NPM host bind IP against ADR-0007:
    Permits only loopback (`127.0.0.0/8`, `::1`) or Tailscale CGNAT (`100.64.0.0/10`).
    Rejects `0.0.0.0`, `::`, empty strings, LAN, and public IPs.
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


def is_loopback_ipv4_127(ip_str: str) -> bool:
    """Checks strict `127.0.0.1` binding for standalone workload containers."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    return ip_str.strip() == "127.0.0.1"


def _is_cloudflared_name(name: str) -> bool:
    low = name.lower().lstrip("/")
    return "cloudflared" in low or low.startswith("stratum-tunnel-")


def _is_persistence_engine(name: str, image: str = "", role_label: str = "") -> bool:
    clean = name.lower().lstrip("/")
    if clean in PROXY_NAMES or clean.endswith("-nginx"):
        return False
    if "gatekeeper" in clean or "npm" in clean or "anchor" in clean:
        return False
    haystack = f"{clean} {image.lower()} {role_label.lower()}"
    return any(kw in haystack for kw in ENGINE_KEYWORDS)


def _is_standalone_container(container_info: Dict[str, Any]) -> bool:
    name = str(container_info.get("Name", "")).lower().lstrip("/")
    config = container_info.get("Config", {}) or {}
    labels = config.get("Labels", {}) or {}
    scenario = str(labels.get("com.stratum-core.scenario", "")).lower()
    compose_svc = str(labels.get("com.docker.compose.service", "")).lower()
    return (
        scenario == "standalone"
        or compose_svc == "app-standalone"
        or compose_svc.endswith("-standalone")
        or "-standalone" in name
    )


def evaluate_container_port_bindings(
    containers: List[Dict[str, Any]],
    npm_env_bind: Optional[str] = None,
) -> List[Tuple[str, str]]:
    """
    Evaluates Zero Public Ports compliance across container inspect dicts and optional NPM_ADMIN_BIND.
    Returns a list of `(status, message)` tuples where `status` is `'PASS'` or `'FAIL'`.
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
        ports_map = ((cobj.get("NetworkSettings", {}) or {}).get("Ports", {}) or {})
        is_npm = cname == "stratum-gateway-npm"
        is_standalone = _is_standalone_container(cobj)
        is_engine = _is_persistence_engine(
            cname,
            image=str((cobj.get("Config", {}) or {}).get("Image", "")),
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
                else:
                    if is_standalone and not is_engine and is_loopback_ipv4_127(host_ip):
                        results.append((
                            "PASS",
                            f"Standalone app '{cname}' binds strictly to loopback '{host_ip}:{host_port}->{container_port}'.",
                        ))
                    else:
                        any_violation = True
                        results.append((
                            "FAIL",
                            f"Container '{cname}' publishes host port '{host_ip}:{host_port}->{container_port}' outside standalone 127.0.0.1 exception.",
                        ))

    if not any_violation:
        results.append(("PASS", "Zero active container port-binding violations detected (no 0.0.0.0 or ::)."))

    return results


def detect_profile_conflicts(
    env_profiles_map: Dict[str, List[str]],
    containers: List[Dict[str, Any]],
) -> List[str]:
    """
    Detects incompatible Stratum profile combinations across `.env` `COMPOSE_PROFILES`
    and simultaneously running containers. Returns a list of human-readable conflict errors.
    """
    conflicts: List[str] = []

    for source_label, profs in env_profiles_map.items():
        pset = {p.strip().lower() for p in profs if p and p.strip()}
        if not pset:
            continue
        if "all" in pset:
            conflicts.append(f"Disallowed legacy profile 'all' configured in {source_label}.")
        if "multi-org" in pset and "unique-org" in pset:
            conflicts.append(f"Incompatible COMPOSE_PROFILES 'multi-org' + 'unique-org' in {source_label}.")
        if "multi-org" in pset and "multi-org-dedicated" in pset:
            conflicts.append(f"Incompatible COMPOSE_PROFILES 'multi-org' + 'multi-org-dedicated' in {source_label}.")
        if "unique-org" in pset and "unique-org-dedicated" in pset:
            conflicts.append(f"Incompatible COMPOSE_PROFILES 'unique-org' + 'unique-org-dedicated' in {source_label}.")
        if "standalone" in pset and pset.intersection(
            {"multi-org", "multi-org-dedicated", "unique-org", "unique-org-dedicated", "outbound"}
        ):
            conflicts.append(
                f"Incompatible COMPOSE_PROFILES 'standalone' combined with production/outbound profile in {source_label}: {sorted(pset)}."
            )

    has_multi_org = False
    has_unique_org_gateway = False
    has_unique_org_any = False
    has_prod_infra = False
    has_standalone = False
    project_scenarios: Dict[str, Set[str]] = {}

    for cobj in containers:
        cname = str(cobj.get("Name", "")).lower().lstrip("/")
        labels = ((cobj.get("Config", {}) or {}).get("Labels", {}) or {})
        scenario = str(labels.get("com.stratum-core.scenario", "")).strip().lower()
        compose_svc = str(labels.get("com.docker.compose.service", "")).strip().lower()
        compose_project = str(labels.get("com.docker.compose.project", "")).strip().lower()
        if not compose_project:
            compose_project = re.sub(
                r"-(unique-org-dedicated|unique-org|multi-org-dedicated|multi-org|standalone)$",
                "",
                cname,
            )
        role_label = str(labels.get("com.stratum-core.role", "")).strip().lower()

        if scenario == "all":
            conflicts.append(f"Container '{cname}' declares disallowed legacy scenario/profile 'all'.")

        if cname.startswith("stratum-org-") or cname.startswith("stratum-tunnel-"):
            has_multi_org = True
            has_prod_infra = True

        if cname in ("stratum-gateway-cloudflared", "stratum-gateway-npm", "stratum-apps-gatekeeper"):
            has_unique_org_gateway = True
            has_unique_org_any = True
            has_prod_infra = True

        if cname in ("stratum-dmz-anchor", "stratum-database-postgres", "stratum-database-mongodb", "stratum-database-nginx"):
            has_prod_infra = True

        if _is_standalone_container(cobj):
            has_standalone = True
            project_scenarios.setdefault(compose_project, set()).add("standalone")
            continue

        is_gateway_or_core = cname.startswith("stratum-gateway-") or cname == "stratum-apps-gatekeeper" or role_label in (
            "edge-tunnel", "reverse-proxy", "apps-gatekeeper"
        )
        if not is_gateway_or_core:
            detected_scenario: Optional[str] = None
            if scenario in ("multi-org", "multi-org-dedicated", "unique-org", "unique-org-dedicated"):
                detected_scenario = scenario
            elif compose_svc.endswith("-unique-org-dedicated") or "-unique-org-dedicated" in cname:
                detected_scenario = "unique-org-dedicated"
            elif compose_svc.endswith("-unique-org") or "-unique-org" in cname:
                detected_scenario = "unique-org"
            elif compose_svc.endswith("-multi-org-dedicated") or "-multi-org-dedicated" in cname:
                detected_scenario = "multi-org-dedicated"
            elif compose_svc.endswith("-multi-org") or "-multi-org" in cname:
                detected_scenario = "multi-org"

            if detected_scenario:
                has_prod_infra = True
                project_scenarios.setdefault(compose_project, set()).add(detected_scenario)
                if detected_scenario.startswith("multi-org"):
                    has_multi_org = True
                if detected_scenario.startswith("unique-org"):
                    has_unique_org_any = True

    if has_multi_org and (has_unique_org_gateway or has_unique_org_any):
        conflicts.append(
            "Incompatible simultaneous containers detected: 'multi-org' (stratum-org/tunnels) cannot coexist with 'unique-org' (gateway/apps-gatekeeper)."
        )
    for proj, p_scenarios in sorted(project_scenarios.items()):
        if "unique-org" in p_scenarios and "unique-org-dedicated" in p_scenarios:
            conflicts.append(
                f"Incompatible workload profiles in project '{proj}': 'unique-org' and 'unique-org-dedicated'."
            )
        if "multi-org" in p_scenarios and "multi-org-dedicated" in p_scenarios:
            conflicts.append(
                f"Incompatible workload profiles in project '{proj}': 'multi-org' and 'multi-org-dedicated'."
            )
    if has_standalone and has_prod_infra:
        conflicts.append(
            "Incompatible simultaneous deployment: 'standalone' containers cannot run alongside production Stratum infrastructure."
        )

    return conflicts


def _docker_inspect_json(resource_type: str, names: List[str]) -> List[Dict[str, Any]]:
    if not names:
        return []
    res = subprocess.run(
        ["docker", resource_type, "inspect", *names],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return []
    try:
        parsed = json.loads(res.stdout)
        return parsed if isinstance(parsed, list) else [parsed]
    except Exception:
        return []


def _list_docker_names(resource_type: str, args: List[str]) -> List[str]:
    res = subprocess.run(
        ["docker", resource_type, *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def _discover_env_files(root: Path) -> List[Path]:
    env_paths: List[Path] = [root / comp / ".env" for comp in ("dmz", "gateway", "database", "applications")]
    if root and root.parent.exists():
        for sibling in root.parent.iterdir():
            if sibling.is_dir() and (sibling.name.startswith("stratum-") or sibling.name.endswith("-stratum")):
                candidate = sibling / ".env"
                if candidate.exists() and candidate not in env_paths:
                    env_paths.append(candidate)
        orgs_root = root.parent / "stratum-orgs"
        if orgs_root.is_dir():
            for org_sub in orgs_root.iterdir():
                candidate = org_sub / "stratum-org" / ".env"
                if candidate.exists() and candidate not in env_paths:
                    env_paths.append(candidate)

    for base_dir in (Path("/opt"), Path("/srv")):
        if base_dir.is_dir():
            try:
                for sub in base_dir.iterdir():
                    candidate = sub / "stratum-org" / ".env"
                    if candidate.exists() and candidate not in env_paths:
                        env_paths.append(candidate)
            except Exception:
                pass
    return env_paths


def _probe_app_container(app_name: str, check_gatekeeper: bool) -> List[Tuple[str, str]]:
    """Runs live DNS and gatekeeper 403 probes from inside a running app container."""
    results: List[Tuple[str, str]] = []
    dns_cmd = [
        "sh", "-c",
        "getent hosts stratum-gateway-cloudflared >/dev/null 2>&1 || getent hosts cloudflared >/dev/null 2>&1",
    ]
    code, _, _ = exec_in_container(app_name, dns_cmd)
    if code == 0:
        results.append(("FAIL", f"Live probe: app '{app_name}' resolved cloudflared DNS (expected NXDOMAIN)."))
    else:
        results.append(("PASS", f"Live probe: app '{app_name}' cannot resolve cloudflared DNS."))

    if check_gatekeeper:
        http_cmd = [
            "sh", "-c",
            (
                'if command -v curl >/dev/null 2>&1; then '
                'curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://stratum-apps-gatekeeper:8080/; '
                'elif command -v wget >/dev/null 2>&1; then '
                'wget -qO- -S --timeout=3 http://stratum-apps-gatekeeper:8080/ 2>&1 | grep -oE "HTTP/[0-9.]+ [0-9]+" | tail -n 1 | cut -d " " -f 2; '
                'else echo "NO_HTTP_CLIENT"; fi'
            ),
        ]
        h_code, h_out, _ = exec_in_container(app_name, http_cmd)
        status_str = h_out.strip().splitlines()[-1] if h_out.strip() else ""
        if status_str == "NO_HTTP_CLIENT":
            results.append(("INFO", f"Live probe: '{app_name}' has no curl/wget to probe gatekeeper :8080."))
        elif status_str in ("403", "000") or (h_code != 0 and status_str == ""):
            results.append(("PASS", f"Live probe: '{app_name}' blocked calling gatekeeper :8080 (status={status_str or 'denied'})."))
        else:
            results.append(("FAIL", f"Live probe: '{app_name}' reached gatekeeper :8080 with HTTP {status_str} (expected 403)."))

    return results


def run_diagnostics(live_probes: bool = False) -> None:
    """Runs comprehensive host, network isolation, port-bind, profile, firewall, and live checks."""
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

    # 2. Stratum Core Root Directory Check
    root, source = resolve_stratum_root_with_source()
    if is_valid_stratum_root(root):
        record_pass(t("doc_root_ok", root=root, source=source))
    else:
        record_info(t("doc_root_warn"))

    # 3. Persistent Configuration Check
    cfg_file = get_active_config_file()
    if cfg_file:
        record_pass(t("doc_cfg_ok", file=cfg_file))
    else:
        record_info(t("doc_cfg_auto"))

    # Discover .env files for permissions, NPM_ADMIN_BIND, and COMPOSE_PROFILES checks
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

    # 4. Docker Network Topology, Cardinality, Engine Confinement & Port Bindings
    running_containers: List[Dict[str, Any]] = []
    if docker_ok:
        all_nets = _list_docker_names("network", ["ls", "--format", "{{.Name}}"])
        dynamic_internal_nets = [
            n for n in all_nets
            if n not in CORE_INTERNAL_NETWORKS
            and not re.match(r"^(?:stratum_)?[a-z0-9_-]+_standalone(?:_local)?$", n)
            and (
                re.match(r"^stratum_[a-z0-9-]+_(internal|ingress)$", n)
                or re.match(r"^[a-z0-9-]+_internal$", n)
            )
        ]
        target_internal_nets = list(CORE_INTERNAL_NETWORKS) + sorted(set(dynamic_internal_nets))

        inspected_nets = _docker_inspect_json("network", [n for n in target_internal_nets if n in all_nets])
        net_by_name = {str(n.get("Name", "")): n for n in inspected_nets}

        for net_name in target_internal_nets:
            if net_name not in net_by_name:
                record_info(f"Network '{net_name}' not active in current mode.")
                continue
            is_internal = bool(net_by_name[net_name].get("Internal", False))
            if is_internal:
                record_pass(f"Network '{net_name}' enforces internal: true.")
            else:
                record_fail(f"Network '{net_name}' has Internal={is_internal} (expected true).")

        # Standalone local loopback bridges (enable_icc=false, non-internal so Docker binds 127.0.0.1)
        standalone_bridge_nets = sorted({
            n for n in all_nets
            if re.match(r"^stratum_[a-z0-9_-]+_standalone(?:_local)?$", n)
        })
        if standalone_bridge_nets:
            for st_net in _docker_inspect_json("network", standalone_bridge_nets):
                st_name = str(st_net.get("Name", ""))
                st_icc = str((st_net.get("Options", {}) or {}).get("com.docker.network.bridge.enable_icc", "")).lower()
                if st_icc == "false":
                    record_pass(f"Standalone bridge '{st_name}' enforces enable_icc=false (non-internal for 127.0.0.1 bind).")
                else:
                    record_fail(f"Standalone bridge '{st_name}' has enable_icc='{st_icc}' (expected 'false').")

        # Dedicated NPM admin-bind bridge (non-internal solely for loopback/Tailscale :81)
        npm_admin_net_name = os.environ.get("STRATUM_NPM_ADMIN_NETWORK", "").strip()
        if not npm_admin_net_name and root:
            gw_env_file = root / "gateway" / ".env"
            if gw_env_file.is_file():
                try:
                    gw_cfg = parse_env_file(gw_env_file)
                    npm_admin_net_name = gw_cfg.get("STRATUM_NPM_ADMIN_NETWORK", "").strip()
                except Exception:
                    pass
        if not npm_admin_net_name:
            npm_admin_net_name = "stratum_npm_admin_local"

        if npm_admin_net_name in all_nets:
            for admin_net in _docker_inspect_json("network", [npm_admin_net_name]):
                opts = admin_net.get("Options", {}) or {}
                icc = str(opts.get("com.docker.network.bridge.enable_icc", "")).lower()
                masq = str(opts.get("com.docker.network.bridge.enable_ip_masquerade", "")).lower()
                members = [
                    str(cinfo.get("Name", "")).lstrip("/")
                    for cinfo in (admin_net.get("Containers", {}) or {}).values()
                ]
                non_npm = [m for m in members if m != "stratum-gateway-npm" and "npm" not in m.lower()]
                if icc != "false":
                    record_fail(f"NPM admin bridge '{npm_admin_net_name}' has enable_icc='{icc}' (expected 'false').")
                elif masq != "false":
                    record_fail(
                        f"NPM admin bridge '{npm_admin_net_name}' has enable_ip_masquerade='{masq}' (expected 'false')."
                    )
                elif non_npm:
                    record_fail(
                        f"NPM admin bridge '{npm_admin_net_name}' contains unexpected non-NPM container(s): {non_npm}."
                    )
                else:
                    record_pass(
                        f"NPM admin bridge '{npm_admin_net_name}' enforces enable_icc=false, enable_ip_masquerade=false, NPM-only ({len(members)} member)."
                    )

        # Running containers inspect
        running_ids = _list_docker_names("ps", ["-q"])
        running_containers = _docker_inspect_json("container", running_ids)
        running_names = {str(c.get("Name", "")).lstrip("/") for c in running_containers}
        unique_org_active = (
            "stratum-gateway-cloudflared" in running_names
            or "stratum-apps-gatekeeper" in running_names
            or "stratum_applications" in net_by_name
        ) and not any(n.startswith("stratum-org-") or n.startswith("stratum-tunnel-") for n in running_names)

        # stratum_egress inspection
        if "stratum_egress" in all_nets:
            eg_list = _docker_inspect_json("network", ["stratum_egress"])
            if eg_list:
                eg = eg_list[0]
                icc = str((eg.get("Options", {}) or {}).get("com.docker.network.bridge.enable_icc", "")).lower()
                if icc == "false":
                    record_pass("Network 'stratum_egress' enforces enable_icc=false.")
                else:
                    record_fail(f"Network 'stratum_egress' has enable_icc='{icc}' (expected 'false').")

                eg_members = [
                    str(cinfo.get("Name", "")).lstrip("/")
                    for cinfo in (eg.get("Containers", {}) or {}).values()
                ]
                non_cf = [m for m in eg_members if not _is_cloudflared_name(m)]
                if non_cf:
                    record_fail(f"Network 'stratum_egress' contains non-cloudflared container(s): {non_cf}.")
                elif unique_org_active:
                    if len(eg_members) == 1:
                        record_pass(f"Unique-org 'stratum_egress' exact cardinality verified (1 member: {eg_members[0]}).")
                    else:
                        record_fail(
                            f"Unique-org 'stratum_egress' cardinality is {len(eg_members)} ({eg_members}); expected exactly 1 cloudflared."
                        )
                else:
                    record_pass(f"Multi-org 'stratum_egress' contains only cloudflared members ({len(eg_members)}).")
        else:
            record_info("Network 'stratum_egress' not active.")

        # stratum_gateway_internal inspection
        if "stratum_gateway_internal" in net_by_name:
            gw_net = net_by_name["stratum_gateway_internal"]
            gw_members = [
                str(cinfo.get("Name", "")).lstrip("/")
                for cinfo in (gw_net.get("Containers", {}) or {}).values()
            ]
            if unique_org_active:
                expected_two = len(gw_members) == 2 and any("cloudflared" in m for m in gw_members) and any("npm" in m for m in gw_members)
                if expected_two:
                    record_pass(f"Unique-org 'stratum_gateway_internal' has exact 2 members ({', '.join(sorted(gw_members))}).")
                else:
                    record_fail(
                        f"Unique-org 'stratum_gateway_internal' members={gw_members}; expected exactly 2 (cloudflared + npm)."
                    )
            else:
                if len(gw_members) <= 2:
                    record_pass(f"Network 'stratum_gateway_internal' cardinality <= 2 ({len(gw_members)}).")
                else:
                    record_fail(f"Network 'stratum_gateway_internal' has {len(gw_members)} members (expected <= 2): {gw_members}.")

        # Unique-org startup order check: DMZ -> gateway -> applications -> apps
        has_apps_net = "stratum_applications" in net_by_name
        has_gk = "stratum-apps-gatekeeper" in running_names
        has_gw = "stratum-gateway-npm" in running_names and "stratum_gateway_internal" in net_by_name
        has_dmz = "stratum_dmz" in net_by_name and bool(net_by_name["stratum_dmz"].get("Internal", False))
        uorg_app_containers = [
            str(c.get("Name", "")).lstrip("/")
            for c in running_containers
            if str(c.get("Name", "")).lstrip("/") != "stratum-apps-gatekeeper"
            and "stratum_applications" in ((c.get("NetworkSettings", {}) or {}).get("Networks", {}) or {})
        ]
        if unique_org_active or has_apps_net or has_gk or uorg_app_containers:
            missing_upstream: List[str] = []
            if not has_dmz:
                missing_upstream.append("dmz (stratum_dmz)")
            if (has_apps_net or has_gk or uorg_app_containers) and not has_gw:
                missing_upstream.append("gateway (stratum-gateway-npm / stratum_gateway_internal)")
            if uorg_app_containers and not (has_apps_net and has_gk):
                missing_upstream.append("applications (stratum-apps-gatekeeper / stratum_applications)")
            if missing_upstream:
                record_fail(
                    "Unique-org startup order violation (expected DMZ -> gateway -> applications -> apps): missing "
                    + ", ".join(missing_upstream)
                    + "."
                )
            elif has_apps_net and has_gk:
                if uorg_app_containers:
                    record_pass(
                        f"Unique-org startup order verified: DMZ -> gateway -> applications -> apps ({len(uorg_app_containers)} app container(s))."
                    )
                else:
                    record_pass("Unique-org startup order verified: DMZ -> gateway -> applications (ready for apps).")

        # stratum_outbound inspection
        if "stratum_outbound" in all_nets:
            ob_list = _docker_inspect_json("network", ["stratum_outbound"])
            if ob_list:
                ob = ob_list[0]
                ob_icc = str((ob.get("Options", {}) or {}).get("com.docker.network.bridge.enable_icc", "")).lower()
                if ob_icc != "false":
                    record_fail(f"Network 'stratum_outbound' has enable_icc='{ob_icc}' (expected 'false').")
                ob_members = [
                    str(cinfo.get("Name", "")).lstrip("/")
                    for cinfo in (ob.get("Containers", {}) or {}).values()
                ]
                forbidden_ob = [m for m in ob_members if _is_persistence_engine(m) or _is_cloudflared_name(m)]
                if forbidden_ob:
                    record_fail(f"Network 'stratum_outbound' contains forbidden DB/cache engine or cloudflared: {forbidden_ob}.")
                else:
                    record_pass(f"Network 'stratum_outbound' contains 0 DB/Valkey engines and 0 cloudflared ({len(ob_members)} app member(s)).")

        # Engine Confinement: never attached to stratum_dmz or stratum_applications
        for confined_net in ("stratum_dmz", "stratum_applications"):
            if confined_net not in net_by_name:
                continue
            members = [
                str(cinfo.get("Name", "")).lstrip("/")
                for cinfo in (net_by_name[confined_net].get("Containers", {}) or {}).values()
            ]
            bad_engines = [m for m in members if _is_persistence_engine(m)]
            if bad_engines:
                record_fail(f"Persistence/cache engine(s) {bad_engines} attached directly to '{confined_net}'!")
            else:
                record_pass(f"Engine confinement verified: 0 DB/Valkey engines attached to '{confined_net}'.")

        # Port Binding Audit (Zero Public Ports + NPM_ADMIN_BIND + standalone)
        for status_tag, msg in evaluate_container_port_bindings(running_containers, npm_env_bind=npm_env_bind):
            if status_tag == "PASS":
                record_pass(msg)
            else:
                record_fail(msg)
        if file_npm_bind and env_npm_bind and file_npm_bind != env_npm_bind:
            if is_allowed_admin_bind_ip(file_npm_bind):
                record_pass(f"gateway/.env NPM_ADMIN_BIND='{file_npm_bind}' is within loopback or Tailscale 100.64.0.0/10.")
            else:
                record_fail(f"gateway/.env NPM_ADMIN_BIND='{file_npm_bind}' violates Zero Public Ports (allowed: 127.0.0.0/8, ::1, 100.64.0.0/10).")
    else:
        record_info("Docker network, port-binding, and engine confinement checks skipped (Docker daemon offline).")
        seen_binds: List[str] = []
        for candidate_bind in (env_npm_bind, file_npm_bind):
            if candidate_bind and candidate_bind not in seen_binds:
                seen_binds.append(candidate_bind)
        for bind_val in seen_binds:
            src_label = "env NPM_ADMIN_BIND" if bind_val == env_npm_bind else "gateway/.env NPM_ADMIN_BIND"
            if is_allowed_admin_bind_ip(bind_val):
                record_pass(f"{src_label}='{bind_val}' is within loopback or Tailscale 100.64.0.0/10.")
            else:
                record_fail(f"{src_label}='{bind_val}' violates Zero Public Ports.")

    # 5. Incompatible Profile Combinations Check
    profile_conflicts = detect_profile_conflicts(env_profiles_map, running_containers)
    if profile_conflicts:
        for conflict in profile_conflicts:
            record_fail(conflict)
    else:
        record_pass("No incompatible Stratum Compose profile combinations detected.")

    # 6. Host Kernel Firewall (DOCKER-USER via stratum-firewall.sh verify)
    fw_script = root / "scripts" / "stratum-firewall.sh" if root else None
    is_linux = sys.platform.startswith("linux") and os.name != "nt"
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    has_iptables = bool(shutil.which("iptables"))
    if is_linux and is_root and has_iptables and fw_script and fw_script.is_file():
        fw_res = subprocess.run(
            ["bash", str(fw_script), "verify"],
            capture_output=True,
            text=True,
            check=False,
        )
        if fw_res.returncode == 0:
            record_pass("Kernel DOCKER-USER firewall verified via scripts/stratum-firewall.sh verify.")
        else:
            detail = (fw_res.stdout or fw_res.stderr).strip()
            record_fail(f"Kernel DOCKER-USER firewall verification failed:\n{detail}")
    else:
        reason_parts = []
        if not is_linux:
            reason_parts.append(f"OS={sys.platform}")
        if is_linux and not is_root:
            reason_parts.append("non-root user")
        if is_linux and not has_iptables:
            reason_parts.append("iptables missing")
        if not fw_script or not fw_script.is_file():
            reason_parts.append("scripts/stratum-firewall.sh not found")
        record_info(f"Kernel DOCKER-USER firewall check skipped ({', '.join(reason_parts) or 'unsupported host'}).")

    # 7. Linux Kernel Memory Overcommit Check (for Valkey / Redis RESP)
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
            gk_running = is_container_running("stratum-apps-gatekeeper")
            app_targets = []
            for c in running_containers:
                cname = str(c.get("Name", "")).lstrip("/")
                cimg = str((c.get("Config", {}) or {}).get("Image", ""))
                crole = str(((c.get("Config", {}) or {}).get("Labels", {}) or {}).get("com.stratum-core.role", ""))
                if cname == "stratum-apps-gatekeeper" or _is_persistence_engine(cname, image=cimg, role_label=crole):
                    continue
                if (
                    cname.startswith("stratum-app-")
                    or "stratum_applications" in ((c.get("NetworkSettings", {}) or {}).get("Networks", {}) or {})
                ):
                    app_targets.append(cname)
            if not app_targets:
                record_info("Live probes: no running application containers detected.")
            else:
                for app_name in app_targets:
                    c_nets = next(
                        ((c.get("NetworkSettings", {}) or {}).get("Networks", {}) or {})
                        for c in running_containers
                        if str(c.get("Name", "")).lstrip("/") == app_name
                    )
                    on_apps_net = "stratum_applications" in c_nets
                    for p_status, p_msg in _probe_app_container(app_name, check_gatekeeper=(gk_running and on_apps_net)):
                        if p_status == "PASS":
                            record_pass(p_msg)
                        elif p_status == "FAIL":
                            record_fail(p_msg)
                        else:
                            record_info(p_msg)

            if gk_running:
                dmz_probe_host = None
                for candidate in ("stratum-gateway-npm", "stratum-database-nginx", "stratum-dmz-anchor"):
                    if is_container_running(candidate):
                        dmz_probe_host = candidate
                        break
                if dmz_probe_host:
                    dmz_cmd = [
                        "sh", "-c",
                        (
                            'if command -v curl >/dev/null 2>&1; then '
                            'curl -s -o /dev/null -w "%{http_code}" --max-time 3 -H "X-Stratum-Upstream: npm" http://stratum-apps-gatekeeper:8080/; '
                            'elif command -v wget >/dev/null 2>&1; then '
                            'wget -qO- -S --timeout=3 --header="X-Stratum-Upstream: npm" http://stratum-apps-gatekeeper:8080/ 2>&1 | grep -oE "HTTP/[0-9.]+ [0-9]+" | tail -n 1 | cut -d " " -f 2; '
                            'else echo "NO_HTTP_CLIENT"; fi'
                        ),
                    ]
                    _, dmz_out, _ = exec_in_container(dmz_probe_host, dmz_cmd)
                    dmz_code = dmz_out.strip().splitlines()[-1] if dmz_out.strip() else ""
                    if dmz_code == "NO_HTTP_CLIENT":
                        record_info(f"Live probe: DMZ container '{dmz_probe_host}' lacks curl/wget for gatekeeper 400 probe.")
                    elif dmz_code in ("400", "403"):
                        record_pass(f"Live probe: gatekeeper rejected invalid X-Stratum-Upstream='npm' with HTTP {dmz_code}.")
                    else:
                        record_fail(f"Live probe: gatekeeper returned HTTP '{dmz_code}' for invalid X-Stratum-Upstream='npm' (expected 400).")

    total_checks = passed + failed + info_count
    print("-" * 80)
    print(t("doc_summary", passed=passed, failed=failed, info=info_count, total=total_checks))
    print(t("platform_footer"))

    if failed > 0:
        sys.exit(1)
