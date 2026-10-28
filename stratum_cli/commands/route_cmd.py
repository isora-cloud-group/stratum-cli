"""
Stratum CLI - Organization Ingress Route Controller
===================================================

Educational Architectural Overview:
-----------------------------------
Stratum-Org functions as a sovereign Layer 7 boundary router for each tenant.
Instead of modifying the central platform gateway or core Docker Compose files,
ingress routing is managed purely declaratively within the organization's island
via modular virtual host definitions (`nginx/conf.d/*.conf`).

Junior Study Note:
  Nginx configuration updates in production must be atomic. Creating a backup
  prior to file changes and testing configuration syntax inside the running
  container (`docker exec <container> nginx -t`) BEFORE triggering a hot-reload
  (`nginx -s reload`) prevents invalid syntax from breaking active traffic.
  If syntax testing fails, automatic rollback restores the prior state cleanly.
"""

import os
import re
import shutil
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..core.config import (
    resolve_org_dir,
    sanitize_input_string,
    validate_domain,
    validate_target,
    validate_tenant_identifier,
)
from ..core.docker import exec_in_container, is_container_running
from ..core.exceptions import ConfigurationError, DockerExecutionError, TenantValidationError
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
    max_body: str = "100M"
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

    # Upstream Target (dynamically resolved via Docker DNS inherited from http context)
    set $upstream_{var_safe_service} "{target}";

    # Request Buffer & Upload Limits
    client_max_body_size {safe_max_body};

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
    """
    Executes syntax validation and zero-downtime hot reload on the target Nginx container.

    Returns:
        Tuple[bool, str]: (Success boolean, Status/Error message string).
    """
    if not is_container_running(container_name):
        return False, "container_not_running"

    # 1. Test configuration syntax
    code, stdout, stderr = exec_in_container(container_name, ["nginx", "-t"])
    if code != 0:
        err_msg = stderr.strip() or stdout.strip() or "Syntax test failed"
        return False, err_msg

    # 2. Hot-reload configuration without downtime
    code, stdout, stderr = exec_in_container(container_name, ["nginx", "-s", "reload"])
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
    interactive: bool = True
) -> None:
    """
    Provisions or updates a modular virtual host route in `stratum-org/nginx/conf.d/<service>.conf`.

    Args:
        org: Organization identifier (e.g., 'ICG', 'SGPT').
        service: Service identifier (e.g., 'overleaf', 'nextcloud').
        domain: Hostname / FQDN (e.g., 'latex.icg.com').
        target: Internal Docker upstream host:port (e.g., 'overleaf:80').
        websocket: Enable WebSocket upgrade forwarding headers.
        max_body: Maximum client body size (default: '100M').
        org_dir: Explicit path to stratum-org repository.
        no_reload: If True, skips testing and reloading Nginx.
        interactive: If True and arguments are missing, prompts the user.
    """
    # 1. Validate identifiers
    clean_org = re.sub(r"[^a-zA-Z0-9_-]", "", org.strip())
    clean_service = re.sub(r"[^a-zA-Z0-9_-]", "", service.strip().lower())

    if not clean_org:
        print("[-] Error: Organization identifier cannot be empty.", file=sys.stderr)
        sys.exit(1)
    if not clean_service:
        print("[-] Error: Service identifier cannot be empty.", file=sys.stderr)
        sys.exit(1)

    # 2. Resolve Organization Island directory
    resolved_org_dir, source = resolve_org_dir(clean_org, org_dir)
    conf_d = resolved_org_dir / "nginx" / "conf.d"

    if source in ("cli_argument_not_found", "fallback_convention") and not resolved_org_dir.exists():
        print(
            f"[-] Error: Could not locate organization directory for '{clean_org}'.\n"
            f"    Inspected candidate: '{resolved_org_dir}' (source: {source})\n"
            f"    Please specify the exact path using --org-dir <path> or configure with:\n"
            f"    stratum config set org_dir_{clean_org.lower()} /path/to/stratum-org",
            file=sys.stderr
        )
        sys.exit(1)

    # 3. Interactive prompt for domain and target if not provided
    if not domain:
        if interactive and sys.stdin.isatty():
            default_domain = f"{clean_service}.{clean_org.lower()}.local"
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
            default_target = f"{clean_service}:80"
            target = default_target

    # 4. Strict security validation
    try:
        clean_domain = validate_domain(domain)
        clean_target = validate_target(target)
    except TenantValidationError as e:
        print(f"[-] Validation Error: {e}", file=sys.stderr)
        sys.exit(1)

    clean_max_body = sanitize_input_string(max_body, max_length=16) or "100M"

    # 5. Prepare configuration content and target path
    conf_d.mkdir(parents=True, exist_ok=True)
    target_conf_file = conf_d / f"{clean_service}.conf"
    backup_file = conf_d / f"{clean_service}.conf.bak"

    vhost_content = _generate_nginx_vhost_config(
        org=clean_org,
        service=clean_service,
        domain=clean_domain,
        target=clean_target,
        websocket=websocket,
        max_body=clean_max_body
    )

    # Backup existing configuration if present for atomic rollback
    had_prior_file = target_conf_file.exists()
    if had_prior_file:
        shutil.copy2(target_conf_file, backup_file)

    try:
        # Write new configuration
        with open(target_conf_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(vhost_content)

        # 6. Validate & Reload in container with atomic rollback
        container_name = _get_nginx_container_name(clean_org)
        reload_status = "skipped_no_reload" if no_reload else "pending"

        if not no_reload:
            success, msg = _test_and_reload_nginx(container_name)
            if success:
                reload_status = "active_reloaded"
                if backup_file.exists():
                    backup_file.unlink()
            elif msg == "container_not_running":
                reload_status = "saved_container_offline"
                if backup_file.exists():
                    backup_file.unlink()
            else:
                # Syntax error! Execute rollback
                print(f"[-] Nginx Syntax Validation Failed inside container '{container_name}':", file=sys.stderr)
                print(f"    {msg}", file=sys.stderr)
                print("[-] Initiating automatic atomic rollback...", file=sys.stderr)
                if had_prior_file:
                    shutil.move(backup_file, target_conf_file)
                else:
                    target_conf_file.unlink(missing_ok=True)
                    if backup_file.exists():
                        backup_file.unlink()
                print("[-] Rollback complete. Prior state restored.", file=sys.stderr)
                sys.exit(1)

    except Exception as e:
        if backup_file.exists():
            shutil.move(backup_file, target_conf_file)
        raise ConfigurationError(f"Failed to write route configuration: {e}")

    # 7. Format success output
    print("=" * 80)
    print(t("route_success_title"))
    print("=" * 80)
    print(f"  Organization ....... : {clean_org.upper()}")
    print(f"  Service ............ : {clean_service}")
    print(f"  Domain ............. : {clean_domain}")
    print(f"  Target Upstream .... : {clean_target}")
    print(f"  WebSocket Forwarding : {'Enabled' if websocket else 'Disabled'}")
    print(f"  Max Body Size ...... : {clean_max_body}")
    print(f"  Configuration File . : {target_conf_file}")
    print(f"  Island Directory ... : {resolved_org_dir} ({source})")
    print("-" * 80)

    if reload_status == "active_reloaded":
        print(f"  Status ............. : [PASS] Nginx configuration verified and reloaded (zero downtime)")
    elif reload_status == "saved_container_offline":
        print(f"  Status ............. : [SAVED] Route saved. Container '{container_name}' is offline.")
        print(f"                        Route will activate automatically when stratum-org boots.")
    else:
        print(f"  Status ............. : [SAVED] Route saved (--no-reload specified).")
    print("=" * 80)


def list_routes(org: str, org_dir: Optional[str] = None) -> None:
    """
    Displays an inventory table of all active virtual host routes in `stratum-org`.

    Args:
        org: Organization identifier.
        org_dir: Optional explicit path to stratum-org repository.
    """
    clean_org = re.sub(r"[^a-zA-Z0-9_-]", "", org.strip())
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
    row_fmt    = "  {:<16} {:<28} {:<22} {:<10}"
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
            if not target_match:
                target_match = re.search(r"proxy_pass\s+http://\$upstream_[a-zA-Z0-9_]+;", content)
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
    no_reload: bool = False
) -> None:
    """
    Deletes an existing virtual host route and reloads the Nginx boundary router.

    Args:
        org: Organization identifier.
        service: Service identifier.
        org_dir: Optional explicit path.
        no_reload: If True, skips reloading Nginx.
    """
    clean_org = re.sub(r"[^a-zA-Z0-9_-]", "", org.strip())
    clean_service = re.sub(r"[^a-zA-Z0-9_-]", "", service.strip().lower())

    resolved_org_dir, source = resolve_org_dir(clean_org, org_dir)
    conf_d = resolved_org_dir / "nginx" / "conf.d"
    target_conf = conf_d / f"{clean_service}.conf"

    if not target_conf.exists():
        print(f"[-] Error: Route '{clean_service}.conf' does not exist in {conf_d}", file=sys.stderr)
        sys.exit(1)

    backup_temp = conf_d / f"{clean_service}.conf.del_bak"
    shutil.move(target_conf, backup_temp)

    container_name = _get_nginx_container_name(clean_org)
    if not no_reload and is_container_running(container_name):
        success, msg = _test_and_reload_nginx(container_name)
        if not success:
            print(f"[-] Nginx validation failed after route removal. Restoring file...", file=sys.stderr)
            shutil.move(backup_temp, target_conf)
            print(f"[-] Error: {msg}", file=sys.stderr)
            sys.exit(1)

    if backup_temp.exists():
        backup_temp.unlink()

    print("=" * 80)
    print(f"[+] STRATUM INGRESS ROUTE REMOVED")
    print("=" * 80)
    print(f"  Organization ....... : {clean_org.upper()}")
    print(f"  Service ............ : {clean_service}")
    print(f"  Removed File ....... : {target_conf}")
    print(f"  Nginx Reload ....... : {'Reloaded successfully' if not no_reload else 'Skipped'}")
    print("=" * 80)


def reload_routes(org: str, org_dir: Optional[str] = None) -> None:
    """
    Tests Nginx syntax and triggers a zero-downtime hot reload for the organization.

    Args:
        org: Organization identifier.
        org_dir: Optional explicit path.
    """
    clean_org = re.sub(r"[^a-zA-Z0-9_-]", "", org.strip())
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
