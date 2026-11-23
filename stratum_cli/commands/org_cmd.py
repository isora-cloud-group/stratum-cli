"""
Stratum CLI — Organization Island Lifecycle Controller (`stratum org`)
======================================================================

Manages creation, Central NPM bay reconciliation (`docker-compose.bays.yml`),
and GDPR Art. 17-aligned deprovisioning of universal organization islands
(`stratum-org` + `tunnel/` Compose stacks, `.env` secrets with `0600` mode,
`/28` pool networks, and volumes).
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.config import (
    DEFAULT_CACHE_IMAGE,
    DEFAULT_CACHE_VERSION,
    find_stratum_root,
    get_user_home,
    is_valid_stratum_root,
    load_stratum_config,
    resolve_org_dir,
    resolve_org_template_dir,
    validate_slug,
)
from ..core.docker import is_container_running, is_docker_available
from ..core.entropy import generate_secure_secret_with_entropy
from ..core.exceptions import ConfigurationError, StratumError
from ..core.i18n import t

CLOUDFLARED_IMAGE_DEFAULT = "cloudflare/cloudflared"
CLOUDFLARED_VERSION_DEFAULT = "2026.2.0"
NGINX_IMAGE_DEFAULT = "nginx"
NGINX_VERSION_DEFAULT = "1.28-alpine"
DEFAULT_DMZ_SUBNET = "10.201.0.0/26"
DEFAULT_NPM_DMZ_IP = "10.201.0.10"


def _validate_org_dir_path(org_dir: Optional[str]) -> Optional[Path]:
    """Validates an explicit `--org-dir` path against traversal and unsafe targets."""
    if not org_dir:
        return None
    raw = org_dir.strip()
    if not raw or "\x00" in raw:
        raise ConfigurationError("Invalid --org-dir path: empty or contains null bytes.")

    raw_path = Path(raw)
    if ".." in raw_path.parts:
        raise ConfigurationError(
            f"Path traversal detected in --org-dir '{org_dir}': '..' segments are prohibited."
        )

    resolved = raw_path.resolve()
    if resolved == Path(resolved.anchor) or resolved == get_user_home().resolve():
        raise ConfigurationError(
            f"Refusing unsafe organization directory target: '{resolved}'."
        )
    if is_valid_stratum_root(resolved):
        raise ConfigurationError(
            f"Refusing to operate on Stratum-Core root directory as an org island: '{resolved}'."
        )
    return resolved


def _resolve_create_target_dir(clean_org: str, explicit_dir: Optional[Path]) -> Path:
    """Determines the destination directory for `stratum org create`."""
    if explicit_dir is not None:
        return explicit_dir

    cfg = load_stratum_config()
    if cfg.get("org_base_dir"):
        return (Path(cfg["org_base_dir"]).resolve() / clean_org / "stratum-org").resolve()

    opt_dir = Path("/opt")
    if opt_dir.is_dir() and os.access(opt_dir, os.W_OK):
        return (opt_dir / clean_org / "stratum-org").resolve()

    core_root = find_stratum_root()
    return (core_root.parent / "stratum-orgs" / clean_org / "stratum-org").resolve()


def _write_file_atomic(target_path: Path, content: str, mode: Optional[int] = None) -> None:
    """Atomically writes text to `target_path` via temp file + POSIX rename."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target_path.name}_tmp_", dir=str(target_path.parent))
    try:
        if mode is not None and os.name != "nt":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        tmp_path = Path(tmp_name)
        if mode is not None and os.name != "nt":
            os.chmod(tmp_path, mode)
        tmp_path.replace(target_path)
        if mode is not None and os.name != "nt":
            os.chmod(target_path, mode)
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _write_secret_env_atomic(env_path: Path, lines: List[str]) -> None:
    """Writes `.env` atomically with strict 0600 permissions on POSIX from creation."""
    _write_file_atomic(env_path, "\n".join(lines) + "\n", mode=0o600)


def _copy_org_template(template_dir: Path, target_dir: Path) -> List[str]:
    """Copies non-secret scaffold files (including `tunnel/`) from `../stratum-org` to `target_dir`."""
    copied: List[str] = []
    if template_dir.resolve() == target_dir.resolve():
        return copied

    skip_names = {".git", ".env", "__pycache__"}
    for item in template_dir.iterdir():
        if item.name in skip_names or item.name.startswith("AUDITORIA"):
            continue
        dest = target_dir / item.name
        if item.is_dir():
            if item.name == "nginx":
                dest_nginx = target_dir / "nginx"
                dest_conf_d = dest_nginx / "conf.d"
                dest_conf_d.mkdir(parents=True, exist_ok=True)
                for fname in ("nginx.conf.template", "nginx.conf"):
                    src_conf = item / fname
                    if src_conf.is_file() and not (dest_nginx / fname).exists():
                        shutil.copy2(src_conf, dest_nginx / fname)
                        copied.append(f"nginx/{fname}")
                gitkeep = dest_conf_d / ".gitkeep"
                if not gitkeep.exists():
                    gitkeep.touch()
            else:
                if not dest.exists():
                    shutil.copytree(
                        item,
                        dest,
                        ignore=shutil.ignore_patterns(".git", ".env", "AUDITORIA*.md", "__pycache__"),
                    )
                    copied.append(f"{item.name}/")
                else:
                    dest_added = False
                    for src_file in item.rglob("*"):
                        rel = src_file.relative_to(item)
                        if any(part in skip_names or part.startswith("AUDITORIA") for part in rel.parts):
                            continue
                        dst_file = dest / rel
                        if src_file.is_dir():
                            dst_file.mkdir(parents=True, exist_ok=True)
                        elif src_file.is_file() and not dst_file.exists():
                            dst_file.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(src_file, dst_file)
                            dest_added = True
                    if dest_added:
                        copied.append(f"{item.name}/")
        elif item.is_file():
            if not dest.exists():
                shutil.copy2(item, dest)
                copied.append(item.name)
    return copied


def discover_bay_networks() -> List[str]:
    """Discovers active per-org ingress bay networks (`stratum.role=bay`, fallback pattern)."""
    bays: List[str] = []
    if not is_docker_available():
        return bays

    res = subprocess.run(
        ["docker", "network", "ls", "--filter", "label=stratum.role=bay", "--format", "{{.Name}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
        for line in res.stdout.splitlines():
            name = line.strip()
            if name and name not in bays:
                bays.append(name)

    if not bays:
        res_all = subprocess.run(
            ["docker", "network", "ls", "--format", "{{.Name}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res_all.returncode == 0:
            for line in res_all.stdout.splitlines():
                name = line.strip()
                if re.match(r"^stratum_[a-z0-9-]+_ingress$", name) and name not in bays:
                    bays.append(name)

    return sorted(bays)


def render_bays_compose_yaml(bay_names: List[str]) -> str:
    """Renders `gateway/docker-compose.bays.yml` declaring active org bays for Central NPM."""
    header = (
        "# ============================================================================\n"
        "# STRATUM-CORE — Gateway Per-Organization Bays Override\n"
        "# Auto-managed by `stratum-cli` (`stratum org create`, `stratum org delete`,\n"
        "# `stratum doctor --reconcile`). Preserves Central NPM bay attachments across\n"
        "# `docker compose up -d --force-recreate`.\n"
        "# ============================================================================\n"
    )
    if not bay_names:
        return header + "\nservices:\n  npm: {}\n"

    lines = [header, "", "services:", "  npm:", "    networks:"]
    for bay in sorted(bay_names):
        lines.append(f"      - {bay}")
    lines.extend(["", "networks:"])
    for bay in sorted(bay_names):
        lines.append(f"  {bay}:")
        lines.append(f"    name: {bay}")
        lines.append("    external: true")
    return "\n".join(lines) + "\n"


def sync_gateway_bays(core_root: Optional[Path] = None) -> Dict[str, Any]:
    """
    Reconciles Central NPM bay attachments:
      (a) Connects `stratum-gateway-npm` to every active bay network (`stratum.role=bay`).
      (b) Atomically writes `stratum-core/gateway/docker-compose.bays.yml`.
    """
    bays = discover_bay_networks()
    connected: List[str] = []

    if is_docker_available() and is_container_running("stratum-gateway-npm"):
        for bay in bays:
            res = subprocess.run(
                ["docker", "network", "connect", bay, "stratum-gateway-npm"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0 or "already exists" in (res.stderr or "").lower():
                connected.append(bay)

    root = core_root or find_stratum_root()
    bays_file = root / "gateway" / "docker-compose.bays.yml"
    wrote_file = False
    if root.is_dir() and (root / "gateway").is_dir():
        _write_file_atomic(bays_file, render_bays_compose_yaml(bays))
        wrote_file = True

    return {
        "bays": bays,
        "connected": connected,
        "bays_file": str(bays_file) if wrote_file else None,
    }


def create_organization(
    org: str,
    org_dir: Optional[str] = None,
    valkey_password: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """
    Creates/initializes a universal organization island (`stratum-org` + `tunnel/`),
    writing `0600` `.env` secrets with offline entropy and reconciling NPM bay overrides.
    """
    try:
        clean_org = validate_slug(org, "organization")
        explicit_path = _validate_org_dir_path(org_dir)
        target_dir = _resolve_create_target_dir(clean_org, explicit_path)
        template_dir = resolve_org_template_dir()

        if valkey_password is not None:
            if "\x00" in valkey_password or "\r" in valkey_password or "\n" in valkey_password:
                raise ConfigurationError("Valkey password cannot contain null bytes or newlines.")
            print(t("db_cli_password_warn"), file=sys.stderr)
            effective_valkey_hc_pw = valkey_password
        else:
            effective_valkey_hc_pw, _ = generate_secure_secret_with_entropy(length=32, offline_mode=True)

        env_path = target_dir / ".env"
        tunnel_env_path = target_dir / "tunnel" / ".env"

        if dry_run:
            print("=" * 80)
            print(f"[DRY-RUN] {t('org_create_title')}")
            print("=" * 80)
            print(f"  Organization ....... : {clean_org}")
            print(f"  Target Directory ... : {target_dir}")
            print(f"  Template Source .... : {template_dir if template_dir else 'minimal scaffold (no sibling template)'}")
            print(f"  Cache Engine ....... : {DEFAULT_CACHE_IMAGE}:{DEFAULT_CACHE_VERSION} (Valkey ACL BSD-3-Clause)")
            print(f"  Island Env File .... : {env_path} (mode 0600 on POSIX; existing preserved)")
            print(f"  Tunnel Env File .... : {tunnel_env_path} (bay stratum_{clean_org}_ingress -> /28 pool)")
            print("=" * 80)
            return {
                "organization": clean_org,
                "org_dir": str(target_dir),
                "env_file": str(env_path),
                "tunnel_env_file": str(tunnel_env_path),
                "template_dir": str(template_dir) if template_dir else None,
                "status": "dry_run",
            }

        target_dir.mkdir(parents=True, exist_ok=True)
        (target_dir / "nginx" / "conf.d").mkdir(parents=True, exist_ok=True)

        copied_items: List[str] = []
        if template_dir:
            copied_items = _copy_org_template(template_dir, target_dir)
        (target_dir / "tunnel").mkdir(parents=True, exist_ok=True)

        env_existed = env_path.exists()
        if not env_existed:
            env_lines = [
                f"# Stratum Universal Organization Island: {clean_org}",
                f"TENANT_ORG={clean_org}",
                "TZ=America/Bogota",
                "STRATUM_DMZ_NETWORK=stratum_dmz",
                f"STRATUM_DMZ_SUBNET={DEFAULT_DMZ_SUBNET}",
                f"NPM_DMZ_IP={DEFAULT_NPM_DMZ_IP}",
                f"TENANT_NETWORK=stratum_{clean_org}_internal",
                f"VALKEY_HEALTHCHECK_PASSWORD={effective_valkey_hc_pw}",
                "VALKEY_MAXMEMORY=256mb",
                "VALKEY_MAXMEMORY_POLICY=allkeys-lru",
                "VALKEY_MEM_LIMIT=384m",
                f"NGINX_IMAGE={NGINX_IMAGE_DEFAULT}",
                f"NGINX_VERSION={NGINX_VERSION_DEFAULT}",
                f"STRATUM_CACHE_IMAGE={DEFAULT_CACHE_IMAGE}",
                f"STRATUM_CACHE_VERSION={DEFAULT_CACHE_VERSION}",
            ]
            _write_secret_env_atomic(env_path, env_lines)
        elif os.name != "nt":
            os.chmod(env_path, 0o600)

        tunnel_env_existed = tunnel_env_path.exists()
        if not tunnel_env_existed:
            tunnel_lines = [
                f"# Stratum Sovereign Tunnel Agent: {clean_org}",
                f"TENANT_ORG={clean_org}",
                "TZ=America/Bogota",
                "CF_TUNNEL_TOKEN=",
                "STRATUM_TUNNEL_NETWORK=stratum_tunnel",
                f"TENANT_INGRESS_NETWORK=stratum_{clean_org}_ingress",
                f"CLOUDFLARED_IMAGE={CLOUDFLARED_IMAGE_DEFAULT}",
                f"CLOUDFLARED_VERSION={CLOUDFLARED_VERSION_DEFAULT}",
            ]
            _write_secret_env_atomic(tunnel_env_path, tunnel_lines)
        elif os.name != "nt":
            os.chmod(tunnel_env_path, 0o600)

        bay_sync = {"bays": [], "connected": [], "bays_file": None}
        if is_docker_available():
            bay_sync = sync_gateway_bays()

        print("=" * 80)
        print(t("org_create_title"))
        print("=" * 80)
        print(f"  Organization ....... : {clean_org}")
        print(f"  Island Directory ... : {target_dir}")
        print(f"  Template Source .... : {template_dir if template_dir else 'minimal scaffold'}")
        if copied_items:
            print(f"  Copied Artifacts ... : {', '.join(copied_items)}")
        print(f"  Cache Engine ....... : {DEFAULT_CACHE_IMAGE}:{DEFAULT_CACHE_VERSION}")
        print(f"  Island Env ......... : {env_path} [{'PRESERVED' if env_existed else 'CREATED 0600'}]")
        print(f"  Tunnel Env ......... : {tunnel_env_path} [{'PRESERVED' if tunnel_env_existed else 'CREATED 0600'}]")
        if bay_sync.get("bays_file"):
            print(f"  Gateway Bays Sync .. : {bay_sync['bays_file']} ({len(bay_sync['bays'])} bay(s))")
        print("=" * 80)

        return {
            "organization": clean_org,
            "org_dir": str(target_dir),
            "env_file": str(env_path),
            "tunnel_env_file": str(tunnel_env_path),
            "env_created": not env_existed,
            "bays_synced": bay_sync.get("bays", []),
            "status": "exists" if env_existed else "created",
        }
    except StratumError as err:
        print(f"[-] Error: {err.message}", file=sys.stderr)
        sys.exit(err.exit_code)
    except Exception as exc:
        print(f"[-] Unexpected Error: {exc}", file=sys.stderr)
        sys.exit(1)


def delete_organization(
    org: str,
    org_dir: Optional[str] = None,
    dry_run: bool = False,
    yes: bool = False,
) -> Dict[str, Any]:
    """
    Atomically deprovisions an organization island: tears down `tunnel/` and root
    Compose stacks, detaches Central NPM from the bay, deletes org networks and
    volumes, cleans `.env` state, and regenerates `gateway/docker-compose.bays.yml`.
    """
    try:
        clean_org = validate_slug(org, "organization")
        explicit_path = _validate_org_dir_path(org_dir)

        if explicit_path is not None:
            resolved_dir = explicit_path
            source = "cli_argument"
        else:
            resolved_dir, source = resolve_org_dir(clean_org, None)

        if resolved_dir == Path(resolved_dir.anchor) or is_valid_stratum_root(resolved_dir):
            raise ConfigurationError(f"Refusing unsafe deletion target: '{resolved_dir}'.")

        bay_network = f"stratum_{clean_org}_ingress"
        org_networks = [f"stratum_{clean_org}_internal", bay_network]
        volume_prefix = f"stratum-org-{clean_org}-"

        if dry_run:
            print("=" * 80)
            print(f"[DRY-RUN] {t('org_delete_title')}")
            print("=" * 80)
            print(f"  Organization ....... : {clean_org}")
            print(f"  Target Directory ... : {resolved_dir} (source: {source})")
            print("  Compose Stacks ..... : tunnel/ and root docker compose down -v --remove-orphans")
            print(f"  NPM Detach & Bays .. : docker network disconnect -f {bay_network} stratum-gateway-npm + sync bays")
            print(f"  Networks to Remove . : {', '.join(org_networks)}")
            print(f"  Volume Prefix ...... : {volume_prefix}*")
            print("=" * 80)
            return {
                "organization": clean_org,
                "org_dir": str(resolved_dir),
                "networks": org_networks,
                "status": "dry_run",
            }

        if not resolved_dir.exists():
            raise ConfigurationError(
                f"Organization directory for '{clean_org}' not found at '{resolved_dir}'. "
                "Specify --org-dir <path>."
            )

        if not yes:
            if not sys.stdin.isatty():
                print(
                    f"[-] Error: Deleting organization '{clean_org}' requires --yes in non-interactive mode.",
                    file=sys.stderr,
                )
                sys.exit(1)
            confirm = input(
                f"[!] Destructive action! Type '{clean_org}' to delete org '{clean_org}' ({resolved_dir}): "
            ).strip()
            if confirm != clean_org:
                print("[-] Confirmation mismatch. Aborted.", file=sys.stderr)
                sys.exit(1)

        docker_actions: List[str] = []
        if is_docker_available():
            tunnel_dir = resolved_dir / "tunnel"
            if (tunnel_dir / "docker-compose.yml").is_file():
                subprocess.run(
                    ["docker", "compose", "down", "-v", "--remove-orphans"],
                    cwd=str(tunnel_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                docker_actions.append("tunnel_compose_down")

            if (resolved_dir / "docker-compose.yml").is_file():
                subprocess.run(
                    ["docker", "compose", "down", "-v", "--remove-orphans"],
                    cwd=str(resolved_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                docker_actions.append("org_compose_down")

            if is_container_running("stratum-gateway-npm"):
                disc = subprocess.run(
                    ["docker", "network", "disconnect", "-f", bay_network, "stratum-gateway-npm"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if disc.returncode == 0:
                    docker_actions.append(f"npm_disconnect:{bay_network}")

            for net in org_networks:
                res = subprocess.run(
                    ["docker", "network", "rm", net],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode == 0:
                    docker_actions.append(f"network:{net}")

            vol_ls = subprocess.run(
                ["docker", "volume", "ls", "--format", "{{.Name}}"],
                capture_output=True,
                text=True,
                check=False,
            )
            if vol_ls.returncode == 0:
                for vol in vol_ls.stdout.splitlines():
                    vol_name = vol.strip()
                    if vol_name.startswith(volume_prefix):
                        subprocess.run(
                            ["docker", "volume", "rm", vol_name],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        docker_actions.append(f"volume:{vol_name}")

        # Clean sensitive .env files and route configs; remove dir only if not a git checkout
        for env_file in (resolved_dir / ".env", resolved_dir / "tunnel" / ".env"):
            if env_file.is_file():
                env_file.unlink()
        conf_d = resolved_dir / "nginx" / "conf.d"
        if conf_d.is_dir():
            for conf in conf_d.glob("*.conf"):
                conf.unlink(missing_ok=True)

        dir_removed = False
        if not (resolved_dir / ".git").exists():
            shutil.rmtree(resolved_dir)
            dir_removed = True

        if is_docker_available():
            sync_gateway_bays()
            docker_actions.append("sync_gateway_bays")

        print("=" * 80)
        print(t("org_delete_title"))
        print("=" * 80)
        print(f"  Organization ....... : {clean_org}")
        print(f"  Target Directory ... : {resolved_dir} ({'removed' if dir_removed else 'secrets/routes cleaned; git repo kept'})")
        print(f"  Docker Resources ... : {', '.join(docker_actions) if docker_actions else 'none active'}")
        print("=" * 80)

        return {
            "organization": clean_org,
            "org_dir": str(resolved_dir),
            "dir_removed": dir_removed,
            "docker_actions": docker_actions,
            "status": "deleted",
        }
    except StratumError as err:
        print(f"[-] Error: {err.message}", file=sys.stderr)
        sys.exit(err.exit_code)
    except Exception as exc:
        print(f"[-] Unexpected Error: {exc}", file=sys.stderr)
        sys.exit(1)
