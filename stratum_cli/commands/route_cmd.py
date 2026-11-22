"""
Stratum CLI - Organization Ingress Route & Unique-Org Gatekeeper Controller
===========================================================================

Manages declarative Layer 7 Nginx virtual hosts (`stratum-org/nginx/conf.d/*.conf`)
with atomic `nginx -t` validation + rollback + `nginx -s reload`, Nextcloud
`notify_push` (`/push`) WebSocket routing, and `unique-org` gatekeeper header
validation (`X-Stratum-Upstream: app-<project>`, `X-Stratum-Port`).
"""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from ..core.config import (
    resolve_org_dir,
    sanitize_input_string,
    validate_cidr,
    validate_domain,
    validate_slug,
    validate_target,
    validate_unique_org_port,
    validate_unique_org_upstream,
)
from ..core.docker import exec_in_container, is_container_running, is_docker_available
from ..core.exceptions import ConfigurationError, StratumError, TenantValidationError
from ..core.i18n import t


def _get_nginx_container_name(org: str) -> str:
    """Returns the standardized container name for the tenant's Nginx boundary router."""
    clean_org = re.sub(r"[^a-zA-Z0-9_-]", "", org.strip().lower())
    return f"stratum-org-{clean_org}-nginx"


def _generate_nginx_vhost_config(
    org: str,
    service: str,
    domain: str,
    target: str,
    websocket: bool = True,
    max_body: str = "100M",
    push_target: Optional[str] = None,
    ingress_subnet: Optional[str] = None,
) -> str:
    """
    Renders a hardened, production-ready Nginx server block configuration.

    Dynamic Upstream Resolution:
      By assigning the upstream target to an Nginx variable with the Docker embedded DNS
      resolver (127.0.0.11 valid=10s ipv6=off), Nginx boots cleanly and remains operational
      even when target workload containers are temporarily stopped or redeploying.
    """
    clean_org_upper = org.strip().upper()
    clean_service = service.strip().lower()
    var_safe_service = re.sub(r"[^a-zA-Z0-9_]", "_", clean_service)
    safe_max_body = max_body if re.match(r"^[0-9]+[kKmMgG]?$", str(max_body).strip()) else "100M"

    timeout_val = "3600s" if websocket else "60s"
    ws_block = ""
    if websocket:
        ws_block = """
        # WebSocket Upgrade Protocol Mapping
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
"""

    acl_block = ""
    if ingress_subnet:
        acl_block = f"""
    # Ingress Subnet Restriction (CON-01: allow only tenant ingress bridge)
    allow {ingress_subnet};
    deny all;
"""

    push_var_line = ""
    push_location_block = ""
    if push_target:
        push_var_line = f'\n    set $upstream_{var_safe_service}_push "{push_target}";'
        push_location_block = f"""
    # Nextcloud notify_push WebSocket Subroute
    location /push {{
        rewrite ^/push/?(.*)$ /$1 break;
        proxy_pass http://$upstream_{var_safe_service}_push;
        proxy_http_version 1.1;

        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $forwarded_proto;

        proxy_connect_timeout 60s;
        proxy_send_timeout 3600s;
        proxy_read_timeout 3600s;
        proxy_buffering off;
    }}
"""

    return f"""# ============================================================================
# STRATUM-CORE - Sovereign Organization Ingress Route
# Organization ...: {clean_org_upper}
# Service ........: {clean_service}
# Domain .........: {domain}
# Target Upstream : {target}
# Managed By .....: Stratum CLI (stratum route)
# ============================================================================

server {{
    listen 80;
    server_name {domain};
{acl_block}
    # Upstream Target (dynamically resolved via Docker DNS inherited from http context)
    set $upstream_{var_safe_service} "{target}";{push_var_line}

    # Request Buffer & Upload Limits
    client_max_body_size {safe_max_body};
{push_location_block}
    # Reverse Proxy Forwarding
    location / {{
        proxy_pass http://$upstream_{var_safe_service};
        proxy_http_version 1.1;
{ws_block}
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $forwarded_proto;

        # Resilient Upstream Timeouts (Extended for WebSockets and real-time streaming)
        proxy_connect_timeout 60s;
        proxy_send_timeout {timeout_val};
        proxy_read_timeout {timeout_val};
        proxy_buffering off;
    }}
}}
"""


def _test_and_reload_nginx(container_name: str) -> Tuple[bool, str]:
    """Executes syntax validation and zero-downtime hot reload on the target Nginx container."""
    if not is_container_running(container_name):
        return False, "container_not_running"

    test_cmd = ["sh", "-c", 'CFG=/etc/nginx/nginx.conf; [ -f /tmp/nginx.conf ] && CFG=/tmp/nginx.conf; nginx -c "$CFG" -t']
    code, stdout, stderr = exec_in_container(container_name, test_cmd)
    if code != 0:
        err_msg = stderr.strip() or stdout.strip() or "Syntax test failed"
        return False, err_msg

    reload_cmd = ["sh", "-c", 'CFG=/etc/nginx/nginx.conf; [ -f /tmp/nginx.conf ] && CFG=/tmp/nginx.conf; nginx -c "$CFG" -s reload']
    code, stdout, stderr = exec_in_container(container_name, reload_cmd)
    if code != 0:
        err_msg = stderr.strip() or stdout.strip() or "Reload signal failed"
        return False, err_msg

    return True, "reloaded"


def add_route(
    org: str,
    service: str,
    domain: Optional[str] = None,
    target: Optional[str] = None,
    websocket: bool = True,
    max_body: str = "100M",
    org_dir: Optional[str] = None,
    no_reload: bool = False,
    interactive: bool = True,
    push_target: Optional[str] = None,
    ingress_subnet: Optional[str] = None,
) -> None:
    """
    Provisions or updates a modular virtual host route in `stratum-org/nginx/conf.d/<service>.conf`.
    """
    try:
        clean_org = validate_slug(org, "organization")
        clean_service = validate_slug(service, "service")
    except TenantValidationError as exc:
        print(f"[-] Validation Error: {exc}", file=sys.stderr)
        sys.exit(1)

    resolved_org_dir, source = resolve_org_dir(clean_org, org_dir)
    conf_d = resolved_org_dir / "nginx" / "conf.d"

    if source in ("cli_argument_not_found", "fallback_convention") and not resolved_org_dir.exists():
        print(
            f"[-] Error: Could not locate organization directory for '{clean_org}'.\n"
            f"    Inspected candidate: '{resolved_org_dir}' (source: {source})\n"
            f"    Please specify the exact path using --org-dir <path> or initialize with:\n"
            f"    stratum org create {clean_org} --org-dir /path/to/stratum-org",
            file=sys.stderr,
        )
        sys.exit(1)

    if not domain:
        if interactive and sys.stdin.isatty():
            default_domain = f"{clean_service}.{clean_org}.local"
            prompt_str = f"Enter domain for service '{clean_service}' [{default_domain}]: "
            user_domain = input(prompt_str).strip()
            domain = user_domain if user_domain else default_domain
        else:
            print("[-] Error: Missing required argument: --domain", file=sys.stderr)
            sys.exit(1)

    if not target:
        if interactive and sys.stdin.isatty():
            default_target = f"{clean_service}:80"
            prompt_str = f"Enter internal target upstream [{default_target}]: "
            user_target = input(prompt_str).strip()
            target = user_target if user_target else default_target
        else:
            target = f"{clean_service}:80"

    try:
        clean_domain = validate_domain(domain)
        clean_target = validate_target(target)
        clean_push_target = validate_target(push_target) if push_target else None
        clean_ingress_subnet = validate_cidr(ingress_subnet) if ingress_subnet else None
    except TenantValidationError as e:
        print(f"[-] Validation Error: {e}", file=sys.stderr)
        sys.exit(1)

    raw_max_body = sanitize_input_string(max_body, max_length=16) or "100M"
    safe_max_body = raw_max_body if re.match(r"^[0-9]+[kKmMgG]?$", raw_max_body) else "100M"

    conf_d.mkdir(parents=True, exist_ok=True)
    target_conf_file = conf_d / f"{clean_service}.conf"
    backup_file = conf_d / f"{clean_service}.conf.bak"

    vhost_content = _generate_nginx_vhost_config(
        org=clean_org,
        service=clean_service,
        domain=clean_domain,
        target=clean_target,
        websocket=websocket,
        max_body=safe_max_body,
        push_target=clean_push_target,
        ingress_subnet=clean_ingress_subnet,
    )

    had_prior_file = target_conf_file.exists()
    if had_prior_file:
        shutil.copy2(target_conf_file, backup_file)

    try:
        with open(target_conf_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(vhost_content)

        container_name = _get_nginx_container_name(clean_org)
        reload_status = "skipped_no_reload" if no_reload else "pending"

        if not no_reload:
            success, msg = _test_and_reload_nginx(container_name)
            if success:
                reload_status = "active_reloaded"
                backup_file.unlink(missing_ok=True)
            elif msg == "container_not_running":
                reload_status = "saved_container_offline"
                backup_file.unlink(missing_ok=True)
            else:
                print(f"[-] Nginx Syntax Validation Failed inside container '{container_name}':", file=sys.stderr)
                print(f"    {msg}", file=sys.stderr)
                print("[-] Initiating automatic atomic rollback...", file=sys.stderr)
                if had_prior_file and backup_file.exists():
                    shutil.move(backup_file, target_conf_file)
                else:
                    target_conf_file.unlink(missing_ok=True)
                    backup_file.unlink(missing_ok=True)
                print("[-] Rollback complete. Prior state restored.", file=sys.stderr)
                sys.exit(1)
        else:
            backup_file.unlink(missing_ok=True)

    except Exception as e:
        if backup_file.exists():
            shutil.move(backup_file, target_conf_file)
        raise ConfigurationError(f"Failed to write route configuration: {e}")

    print("=" * 80)
    print(t("route_success_title"))
    print("=" * 80)
    print(f"  Organization ....... : {clean_org.upper()}")
    print(f"  Service ............ : {clean_service}")
    print(f"  Domain ............. : {clean_domain}")
    print(f"  Target Upstream .... : {clean_target}")
    if clean_push_target:
        print(f"  Push Target (/push)  : {clean_push_target}")
    if clean_ingress_subnet:
        print(f"  Allowed Ingress CIDR : {clean_ingress_subnet}")
    print(f"  WebSocket Forwarding : {'Enabled' if websocket else 'Disabled'}")
    print(f"  Max Body Size ...... : {safe_max_body}")
    print(f"  Configuration File . : {target_conf_file}")
    print(f"  Island Directory ... : {resolved_org_dir} ({source})")
    print("-" * 80)

    if reload_status == "active_reloaded":
        print("  Status ............. : [PASS] Nginx configuration verified and reloaded (zero downtime)")
    elif reload_status == "saved_container_offline":
        print(f"  Status ............. : [SAVED] Route saved. Container '{container_name}' is offline.")
        print("                        Route will activate automatically when stratum-org boots.")
    else:
        print("  Status ............. : [SAVED] Route saved (--no-reload specified).")
    print("=" * 80)


def list_routes(org: str, org_dir: Optional[str] = None) -> None:
    """Displays an inventory table of all active virtual host routes in `stratum-org`."""
    try:
        clean_org = validate_slug(org, "organization")
    except TenantValidationError as exc:
        print(f"[-] Validation Error: {exc}", file=sys.stderr)
        sys.exit(1)

    resolved_org_dir, source = resolve_org_dir(clean_org, org_dir)
    conf_d = resolved_org_dir / "nginx" / "conf.d"

    print("=" * 80)
    print(f" STRATUM-ORG INGRESS ROUTES: {clean_org.upper()}")
    print("=" * 80)
    print(f"  Island Directory: {resolved_org_dir} (source: {source})")

    container_name = _get_nginx_container_name(clean_org)
    running = is_container_running(container_name)
    print(f"  Boundary Router : {container_name} [{'ONLINE' if running else 'OFFLINE'}]")
    print("-" * 80)

    if not conf_d.exists():
        print(f"  No route configurations directory found at: {conf_d}")
        print("=" * 80)
        return

    conf_files = sorted([f for f in conf_d.glob("*.conf") if f.is_file()])
    if not conf_files:
        print("  No active routes registered. Use 'stratum route add' to configure a route.")
        print("=" * 80)
        return

    header_fmt = "  {:<16} {:<28} {:<22} {:<10}"
    row_fmt = "  {:<16} {:<28} {:<22} {:<10}"
    print(header_fmt.format("SERVICE", "DOMAIN", "TARGET UPSTREAM", "STATUS"))
    print("  " + "-" * 76)

    for cfile in conf_files:
        service_name = cfile.stem
        domain = "-"
        target = "-"
        try:
            content = cfile.read_text(encoding="utf-8")
            server_name_match = re.search(r"server_name\s+([^;]+);", content)
            if server_name_match:
                domain = server_name_match.group(1).strip()

            target_match = re.search(r'set\s+\$upstream_[a-zA-Z0-9_]+\s+"([^"]+)";', content)
            if target_match and target_match.lastindex:
                target = target_match.group(1).strip()
            elif "proxy_pass" in content:
                pp_match = re.search(r"proxy_pass\s+http://([^;]+);", content)
                if pp_match:
                    target = pp_match.group(1).strip()
        except Exception:
            pass

        status_label = "ACTIVE" if running else "REGISTERED"
        print(row_fmt.format(service_name[:15], domain[:27], target[:21], status_label))

    print("=" * 80)


def remove_route(
    org: str,
    service: str,
    org_dir: Optional[str] = None,
    no_reload: bool = False,
) -> None:
    """Deletes an existing virtual host route and reloads the Nginx boundary router."""
    try:
        clean_org = validate_slug(org, "organization")
        clean_service = validate_slug(service, "service")
    except TenantValidationError as exc:
        print(f"[-] Validation Error: {exc}", file=sys.stderr)
        sys.exit(1)

    resolved_org_dir, _ = resolve_org_dir(clean_org, org_dir)
    conf_d = resolved_org_dir / "nginx" / "conf.d"
    target_conf = conf_d / f"{clean_service}.conf"

    if not target_conf.exists():
        print(f"[-] Error: Route '{clean_service}.conf' does not exist in {conf_d}", file=sys.stderr)
        sys.exit(1)

    backup_temp = conf_d / f"{clean_service}.conf.del_bak"
    shutil.move(target_conf, backup_temp)

    container_name = _get_nginx_container_name(clean_org)
    reload_msg = "Skipped (--no-reload)"
    if not no_reload:
        if is_container_running(container_name):
            success, msg = _test_and_reload_nginx(container_name)
            if not success:
                print("[-] Nginx validation failed after route removal. Restoring file...", file=sys.stderr)
                shutil.move(backup_temp, target_conf)
                print(f"[-] Error: {msg}", file=sys.stderr)
                sys.exit(1)
            reload_msg = "Reloaded successfully"
        else:
            reload_msg = f"Container '{container_name}' offline (reload not needed)"

    backup_temp.unlink(missing_ok=True)

    print("=" * 80)
    print("[+] STRATUM INGRESS ROUTE REMOVED")
    print("=" * 80)
    print(f"  Organization ....... : {clean_org.upper()}")
    print(f"  Service ............ : {clean_service}")
    print(f"  Removed File ....... : {target_conf}")
    print(f"  Nginx Reload ....... : {reload_msg}")
    print("=" * 80)


def reload_routes(org: str, org_dir: Optional[str] = None) -> None:
    """Tests Nginx syntax and triggers a zero-downtime hot reload for the organization."""
    try:
        clean_org = validate_slug(org, "organization")
    except TenantValidationError as exc:
        print(f"[-] Validation Error: {exc}", file=sys.stderr)
        sys.exit(1)

    resolved_org_dir, source = resolve_org_dir(clean_org, org_dir)
    container_name = _get_nginx_container_name(clean_org)

    print("=" * 80)
    print(f" RELOADING STRATUM BOUNDARY ROUTER: {clean_org.upper()}")
    print("=" * 80)
    print(f"  Container Target ... : {container_name}")
    print(f"  Island Directory ... : {resolved_org_dir} (source: {source})")
    print("-" * 80)

    if not is_container_running(container_name):
        print(f"[-] Warning: Container '{container_name}' is not currently running.", file=sys.stderr)
        print(f"    To start it: cd {resolved_org_dir} && docker compose up -d", file=sys.stderr)
        sys.exit(1)

    success, msg = _test_and_reload_nginx(container_name)
    if success:
        print("[+] [PASS] Configuration syntax valid. Nginx successfully reloaded without downtime.")
    else:
        print(f"[-] [FAIL] Nginx reload error:\n    {msg}", file=sys.stderr)
        sys.exit(1)
    print("=" * 80)


def _discover_stratum_applications_aliases() -> Tuple[bool, Set[str]]:
    """Inspects `stratum_applications` network and returns (network_exists, set_of_aliases)."""
    if not is_docker_available():
        return False, set()
    res = subprocess.run(
        ["docker", "network", "inspect", "stratum_applications"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return False, set()
    try:
        data = json.loads(res.stdout)
        net_obj = data[0] if isinstance(data, list) and data else data
        containers = net_obj.get("Containers", {}) or {}
        aliases: Set[str] = set()
        for cid, cinfo in containers.items():
            cname = str(cinfo.get("Name", "")).strip()
            if cname:
                aliases.add(cname)
            insp = subprocess.run(
                ["docker", "inspect", cid],
                capture_output=True,
                text=True,
                check=False,
            )
            if insp.returncode == 0 and insp.stdout.strip():
                cdata = json.loads(insp.stdout)
                cobj = cdata[0] if isinstance(cdata, list) and cdata else cdata
                nets = (cobj.get("NetworkSettings", {}) or {}).get("Networks", {}) or {}
                app_net = nets.get("stratum_applications", {}) or {}
                for alias in app_net.get("Aliases") or []:
                    aliases.add(str(alias).strip())
        return True, aliases
    except Exception:
        return True, set()


def unique_org_route(
    project: str,
    port: int = 80,
    domain: Optional[str] = None,
    check: bool = False,
) -> Dict[str, str]:
    """
    Validates `unique-org` gatekeeper upstream (`app-<project>`) and port allowlist,
    optionally checks registration in `stratum_applications`, and prints the exact
    Nginx Proxy Manager (NPM) Custom Nginx Configuration snippet.
    """
    try:
        clean_project = validate_slug(project, "project")
        upstream = validate_unique_org_upstream(f"app-{clean_project}")
        valid_port = validate_unique_org_port(port)
        clean_domain = validate_domain(domain) if domain else None
    except StratumError as err:
        print(f"[-] Error: {err.message}", file=sys.stderr)
        sys.exit(err.exit_code)

    alias_status = "not_checked"
    if check:
        net_exists, aliases = _discover_stratum_applications_aliases()
        if not net_exists:
            print(
                "[-] [FAIL] Network 'stratum_applications' is not active or Docker is unavailable.",
                file=sys.stderr,
            )
            sys.exit(1)
        if upstream not in aliases:
            print(
                f"[-] [FAIL] Upstream alias '{upstream}' was NOT found on 'stratum_applications'. "
                f"Active aliases: {sorted(aliases)}",
                file=sys.stderr,
            )
            sys.exit(1)
        alias_status = "verified"

    snippet = (
        f'proxy_set_header X-Stratum-Upstream "{upstream}";\n'
        f'proxy_set_header X-Stratum-Port "{valid_port}";'
    )

    print("=" * 80)
    print(" STRATUM UNIQUE-ORG GATEKEEPER ROUTE CONFIGURATION (NPM)")
    print("=" * 80)
    if clean_domain:
        print(f"  Domain Name ........ : {clean_domain}")
    print("  Forward Hostname ... : stratum-apps-gatekeeper")
    print("  Forward Port ....... : 8080")
    print(f"  Upstream Alias ..... : {upstream}")
    print(f"  Upstream Port ...... : {valid_port}")
    if check:
        print(f"  Network Alias Check  : [PASS] '{upstream}' verified on stratum_applications")
    print("-" * 80)
    print("  Paste into NPM -> Proxy Host -> Advanced -> Custom Nginx Configuration:")
    print("")
    print(snippet)
    print("=" * 80)

    return {
        "upstream": upstream,
        "port": str(valid_port),
        "domain": clean_domain or "",
        "alias_status": alias_status,
        "snippet": snippet,
    }
