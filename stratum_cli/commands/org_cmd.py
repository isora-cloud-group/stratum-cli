"""
Stratum CLI — Organization Island Lifecycle Controller (`stratum org`)
======================================================================

Manages creation and atomic GDPR Art. 17-aligned deprovisioning of sovereign
organization islands (`stratum-org` directories, `.env` secrets with `0600`
permissions, Compose stacks, internal networks, and volumes).
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.config import (
    DEFAULT_CACHE_DIGEST,
    DEFAULT_CACHE_IMAGE,
    DEFAULT_CACHE_VERSION,
    find_stratum_root,
    get_user_home,
    is_valid_stratum_root,
    load_stratum_config,
    resolve_org_dir,
    resolve_org_template_dir,
    validate_cidr,
    validate_slug,
)
from ..core.docker import is_docker_available
from ..core.entropy import generate_secure_secret_with_entropy
from ..core.exceptions import ConfigurationError, StratumError
from ..core.i18n import t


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


def _write_secret_env_atomic(env_path: Path, lines: List[str]) -> None:
    """Writes `.env` atomically with strict 0600 permissions on POSIX from creation."""
    env_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".env_tmp_", dir=str(env_path.parent))
    try:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines) + "\n")
        tmp_path = Path(tmp_name)
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        tmp_path.replace(env_path)
        if os.name != "nt":
            os.chmod(env_path, 0o600)
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _copy_org_template(template_dir: Path, target_dir: Path) -> List[str]:
    """Copies non-secret scaffold files from `../stratum-org` to `target_dir`."""
    copied: List[str] = []
    if template_dir.resolve() == target_dir.resolve():
        return copied

    skip_names = {".git", ".env", "AUDITORIA.md", "__pycache__"}
    for item in template_dir.iterdir():
        if item.name in skip_names:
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
                    shutil.copytree(item, dest, ignore=shutil.ignore_patterns(".git", ".env", "__pycache__"))
                    copied.append(f"{item.name}/")
        elif item.is_file():
            if not dest.exists():
                shutil.copy2(item, dest)
                copied.append(item.name)
    return copied


def create_organization(
    org: str,
    org_dir: Optional[str] = None,
    valkey_password: Optional[str] = None,
    tunnel_subnet: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """
    Creates/initializes a sovereign organization island directory and `.env` configuration.
    Generates secrets via offline physical/kernel entropy without writing secrets to logs/history.
    """
    try:
        clean_org = validate_slug(org, "organization")
        explicit_path = _validate_org_dir_path(org_dir)
        clean_subnet = validate_cidr(tunnel_subnet) if tunnel_subnet else ""
        target_dir = _resolve_create_target_dir(clean_org, explicit_path)
        template_dir = resolve_org_template_dir()

        if valkey_password is not None:
            if "\x00" in valkey_password or "\r" in valkey_password or "\n" in valkey_password:
                raise ConfigurationError("Valkey password cannot contain null bytes or newlines.")
            print(t("db_cli_password_warn"), file=sys.stderr)
            effective_valkey_pw = valkey_password
        else:
            effective_valkey_pw, _ = generate_secure_secret_with_entropy(length=32, offline_mode=True)

        effective_pg_pw, _ = generate_secure_secret_with_entropy(length=32, offline_mode=True)
        effective_mongo_pw, _ = generate_secure_secret_with_entropy(length=32, offline_mode=True)
        env_path = target_dir / ".env"

        if dry_run:
            print("=" * 80)
            print(f"[DRY-RUN] {t('org_create_title')}")
            print("=" * 80)
            print(f"  Organization ....... : {clean_org}")
            print(f"  Target Directory ... : {target_dir}")
            print(f"  Template Source .... : {template_dir if template_dir else 'minimal scaffold (no sibling template)'}")
            print(f"  Cache Engine ....... : {DEFAULT_CACHE_IMAGE}:{DEFAULT_CACHE_VERSION} (Valkey BSD-3-Clause)")
            print(f"  Env File ........... : {env_path} (mode 0600 on POSIX; existing preserved)")
            if clean_subnet:
                print(f"  Tunnel Ingress CIDR  : {clean_subnet}")
            print("=" * 80)
            return {
                "organization": clean_org,
                "org_dir": str(target_dir),
                "env_file": str(env_path),
                "template_dir": str(template_dir) if template_dir else None,
                "tunnel_subnet": clean_subnet or None,
                "status": "dry_run",
            }

        target_dir.mkdir(parents=True, exist_ok=True)
        (target_dir / "nginx" / "conf.d").mkdir(parents=True, exist_ok=True)
        copied_items: List[str] = []
        if template_dir:
            copied_items = _copy_org_template(template_dir, target_dir)

        env_existed = env_path.exists()
        if not env_existed:
            env_lines = [
                f"# Stratum Organization Island: {clean_org}",
                f"TENANT_ORG={clean_org}",
                "TZ=America/Bogota",
                "COMPOSE_PROFILES=multi-org,cache",
                f"TENANT_NETWORK=stratum_{clean_org}_internal",
                f"TENANT_INGRESS_NETWORK=stratum_{clean_org}_ingress",
            ]
            if clean_subnet:
                env_lines.append(f"TENANT_INGRESS_SUBNET={clean_subnet}")
            env_lines.extend([
                "STRATUM_DMZ_NETWORK=stratum_dmz",
                "STRATUM_EGRESS_NETWORK=stratum_egress",
                f"STRATUM_CACHE_IMAGE={DEFAULT_CACHE_IMAGE}",
                f"STRATUM_CACHE_VERSION={DEFAULT_CACHE_VERSION}",
                f"STRATUM_CACHE_DIGEST={DEFAULT_CACHE_DIGEST}",
                f"VALKEY_PASSWORD={effective_valkey_pw}",
                "VALKEY_MAXMEMORY=256mb",
                "POSTGRES_USER=stratum_admin",
                f"POSTGRES_PASSWORD={effective_pg_pw}",
                "MONGO_ROOT_USERNAME=stratum_admin",
                f"MONGO_ROOT_PASSWORD={effective_mongo_pw}",
                "CF_TUNNEL_TOKEN=",
            ])
            _write_secret_env_atomic(env_path, env_lines)
        else:
            if os.name != "nt":
                os.chmod(env_path, 0o600)

        print("=" * 80)
        print(t("org_create_title"))
        print("=" * 80)
        print(f"  Organization ....... : {clean_org}")
        print(f"  Island Directory ... : {target_dir}")
        print(f"  Template Source .... : {template_dir if template_dir else 'minimal scaffold'}")
        if copied_items:
            print(f"  Copied Artifacts ... : {', '.join(copied_items)}")
        print(f"  Cache Engine ....... : {DEFAULT_CACHE_IMAGE}:{DEFAULT_CACHE_VERSION}")
        if env_existed:
            print(f"  Env File ........... : {env_path} [PRESERVED — existing secrets untouched]")
        else:
            print(f"  Env File ........... : {env_path} [CREATED — mode 0600, offline entropy]")
        if clean_subnet:
            print(f"  Tunnel Ingress CIDR  : {clean_subnet}")
        print("=" * 80)

        return {
            "organization": clean_org,
            "org_dir": str(target_dir),
            "env_file": str(env_path),
            "env_created": not env_existed,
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
    Atomically deprovisions an organization island: tears down Compose stack,
    removes org-scoped Docker networks and volumes, and cleans sensitive `.env` state.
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

        org_networks = [f"stratum_{clean_org}_internal", f"stratum_{clean_org}_ingress"]
        volume_prefix = f"stratum-org-{clean_org}-"

        if dry_run:
            print("=" * 80)
            print(f"[DRY-RUN] {t('org_delete_title')}")
            print("=" * 80)
            print(f"  Organization ....... : {clean_org}")
            print(f"  Target Directory ... : {resolved_dir} (source: {source})")
            print(f"  Compose Stack ...... : docker compose down -v --remove-orphans (if compose exists)")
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
            compose_file = resolved_dir / "docker-compose.yml"
            if compose_file.is_file():
                subprocess.run(
                    ["docker", "compose", "down", "-v", "--remove-orphans"],
                    cwd=str(resolved_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                docker_actions.append("compose_down")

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

        # Clean sensitive .env and route configs; remove dir only if not a git checkout
        env_file = resolved_dir / ".env"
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
