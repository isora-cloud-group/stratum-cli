"""
Stratum CLI — Core Configuration, Tenant Validation & Dynamic Resolution
========================================================================

Educational Security Architecture:
----------------------------------
In multi-tenant platforms, input validation is the primary line of defense against:
1. SQL & NoSQL Injection: Restricting identifiers to a strict, safe character set
   (`^[a-z0-9_]+$`) ensures names cannot carry SQL/JS metacharacters.
2. Reserved Namespace Collisions: Blocking reserved engine namespaces (`admin`, `postgres`,
   `template0`, `config`, `local`) prevents accidental corruption of core system catalogs.
3. Length Overflow Attacks: Enforcing engine-specific limits (PostgreSQL NAMEDATALEN = 63 bytes,
   MongoDB namespace limit = 63 bytes).
4. CSPRNG Randomness: Generating entropy using OS-level cryptographic RNGs (`secrets` module).
5. Dynamic Path Resolution: Eliminates hardcoded directories. Supports CLI flags,
   environment variables, standard JSON configuration profiles, sibling repo auto-discovery,
   and safe fallbacks.
6. Atomic Configuration Writes: Ensures configuration files are updated atomically using
   temporary staging files, preventing file corruption on process interruption.
"""

import ipaddress
import json
import os
import re
import secrets
import string
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from .exceptions import ConfigurationError, TenantValidationError


# Runtime CLI override (e.g., passed via `stratum -C /path/to/stratum-core`)
_OVERRIDE_CORE_PATH: Optional[Path] = None

# Canonical identifier & unique-org contract constants
CANONICAL_SLUG_REGEX = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
UNIQUE_ORG_UPSTREAM_REGEX = re.compile(r"^app-[a-z0-9][a-z0-9-]{0,48}$")
ALLOWED_UNIQUE_ORG_PORTS = frozenset({80, 3000, 7867, 8000, 8080})

# Valkey cache image baseline (ADR-0005, BSD-3-Clause)
DEFAULT_CACHE_IMAGE = "valkey/valkey"
DEFAULT_CACHE_VERSION = "8.1-alpine"
DEFAULT_CACHE_DIGEST = "sha256:9971099af41c36e887aabdfe22b80c0fe45df949163dfc9cb434febc57cfc3fc"

# System-reserved database and role names across Mongo & PostgreSQL
RESERVED_NAMESPACES = {
    "admin", "local", "config", "test",
    "postgres", "template0", "template1", "public",
    "root", "system", "master", "stratum", "stratum_admin", "stratum_db"
}


def get_user_home() -> Path:
    """
    Safely retrieves the current user's home directory across Linux, macOS, Windows,
    and headless container environments without throwing unhandled exceptions.
    """
    try:
        return Path.home()
    except Exception:
        fallback_env = os.environ.get("HOME") or os.environ.get("USERPROFILE")
        if fallback_env:
            return Path(fallback_env).resolve()
        return Path.cwd().resolve()


def set_override_core_path(path: Optional[Union[str, Path]]) -> None:
    """Sets a global runtime override for the Stratum-Core root path."""
    global _OVERRIDE_CORE_PATH
    if path:
        _OVERRIDE_CORE_PATH = Path(path).resolve()
    else:
        _OVERRIDE_CORE_PATH = None


def get_override_core_path() -> Optional[Path]:
    """Returns the active runtime override for Stratum-Core root path, if any."""
    return _OVERRIDE_CORE_PATH


def is_valid_stratum_root(candidate: Path) -> bool:
    """
    Validates whether a candidate directory is a legitimate Stratum-Core repository root.
    Checks for the mandatory presence of `dmz/docker-compose.yml` and `database/docker-compose.yml`.
    """
    try:
        if not candidate.is_dir():
            return False
        has_dmz = (candidate / "dmz" / "docker-compose.yml").is_file()
        has_db = (candidate / "database" / "docker-compose.yml").is_file()
        return has_dmz and has_db
    except Exception:
        return False


def get_config_candidates() -> List[Path]:
    """Returns the ordered list of configuration file paths to inspect."""
    candidates: List[Path] = []
    # 1. Custom config path via environment variable
    if os.environ.get("STRATUM_CONFIG"):
        candidates.append(Path(os.environ["STRATUM_CONFIG"]))

    # 2. User-level XDG config standard: ~/.config/stratum/config.json
    try:
        user_config = get_user_home() / ".config" / "stratum" / "config.json"
        candidates.append(user_config)
    except Exception:
        pass

    # 3. System-wide configuration: /etc/stratum/config.json
    candidates.append(Path("/etc/stratum/config.json"))

    return candidates


def get_active_config_file() -> Optional[Path]:
    """Returns the first configuration file that actually exists on the host."""
    for path in get_config_candidates():
        if path.is_file():
            return path
    return None


def get_target_config_file() -> Path:
    """
    Determines the best location to write configuration updates.
    Prefers /etc/stratum/config.json if running as root or directory is writable;
    otherwise falls back to ~/.config/stratum/config.json.
    """
    if os.environ.get("STRATUM_CONFIG"):
        return Path(os.environ["STRATUM_CONFIG"])

    etc_dir = Path("/etc/stratum")
    try:
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        if is_root or (etc_dir.exists() and os.access(etc_dir, os.W_OK)):
            return etc_dir / "config.json"
    except Exception:
        pass

    return get_user_home() / ".config" / "stratum" / "config.json"


def load_stratum_config() -> Dict[str, Any]:
    """
    Loads persistent configuration options from file.
    Merges system-wide and user-specific configurations if present.
    """
    config: Dict[str, Any] = {}
    # Read in reverse order (system first, then user to allow overrides)
    for path in reversed(get_config_candidates()):
        if path.is_file():
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        config.update(data)
            except Exception:
                pass
    return config


def save_stratum_config(updates: Dict[str, Any], target_file: Optional[Path] = None) -> Tuple[Path, Dict[str, Any]]:
    """
    Persists configuration updates to the designated configuration file atomically.
    If writing to the system-wide destination fails due to permissions, it gracefully
    falls back to the user-space configuration (~/.config/stratum/config.json).
    """
    dest = target_file or get_target_config_file()
    fallback_user_config = get_user_home() / ".config" / "stratum" / "config.json"

    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        if target_file is None and dest != fallback_user_config:
            dest = fallback_user_config
            dest.parent.mkdir(parents=True, exist_ok=True)
        else:
            raise

    current_data: Dict[str, Any] = {}
    if dest.is_file():
        try:
            with open(dest, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                if isinstance(loaded, dict):
                    current_data = loaded
        except Exception:
            pass

    current_data.update(updates)

    # Atomic write pattern: write to temporary file in same directory, then atomic rename
    try:
        temp_fd, temp_path = tempfile.mkstemp(
            prefix="stratum_cfg_",
            suffix=".tmp",
            dir=dest.parent
        )
        with os.fdopen(temp_fd, "w", encoding="utf-8") as f:
            json.dump(current_data, f, indent=2, sort_keys=True)
            f.write("\n")
        Path(temp_path).replace(dest)
    except PermissionError:
        if target_file is None and dest != fallback_user_config:
            return save_stratum_config(updates, target_file=fallback_user_config)
        raise

    return dest, current_data


def resolve_stratum_root_with_source() -> Tuple[Path, str]:
    """
    Resolves the Stratum-Core root path and reports the source of resolution.

    Priority order:
    1. Runtime CLI override (--core-path / -C)
    2. Environment variable (STRATUM_CORE_PATH)
    3. Configuration file (core_path in /etc/stratum/config.json or ~/.config/stratum/config.json)
    4. Sibling directory relative to this package installation (e.g. ../stratum-core)
    5. Subdirectory in Current Working Directory (./stratum-core)
    6. Current Working Directory (.)
    7. Standard server paths (/opt/stratum-core, /srv/stratum-core)
    """
    # 1. Runtime CLI override
    if _OVERRIDE_CORE_PATH and is_valid_stratum_root(_OVERRIDE_CORE_PATH):
        return _OVERRIDE_CORE_PATH, "cli_flag"

    # 2. Environment variable
    env_path_str = os.environ.get("STRATUM_CORE_PATH", "").strip()
    if env_path_str:
        candidate = Path(env_path_str).resolve()
        if is_valid_stratum_root(candidate):
            return candidate, "env_var"

    # 3. Persistent config file
    config = load_stratum_config()
    if "core_path" in config and config["core_path"]:
        candidate = Path(config["core_path"]).resolve()
        if is_valid_stratum_root(candidate):
            return candidate, "config_file"

    # 4. Sibling directory auto-discovery
    # Check parent of repo root: e.g. <dir>/stratum-cli -> <dir>/stratum-core
    try:
        package_file = Path(__file__).resolve()
        for parent_depth in [3, 2]:
            if len(package_file.parents) > parent_depth:
                sibling_candidate = (package_file.parents[parent_depth] / "stratum-core").resolve()
                if is_valid_stratum_root(sibling_candidate):
                    return sibling_candidate, "sibling_auto_discovery"
    except Exception:
        pass

    # 5. Subdirectory in Current Working Directory
    cwd_sub = (Path.cwd() / "stratum-core").resolve()
    if is_valid_stratum_root(cwd_sub):
        return cwd_sub, "cwd_subdirectory"

    # 6. Current Working Directory
    cwd_candidate = Path.cwd().resolve()
    if is_valid_stratum_root(cwd_candidate):
        return cwd_candidate, "cwd"

    # 7. Standard server paths
    for std_path in [Path("/opt/stratum-core"), Path("/srv/stratum-core")]:
        if is_valid_stratum_root(std_path):
            return std_path.resolve(), "standard_location"

    # Fallback to configured path, env path, or standard /opt
    if _OVERRIDE_CORE_PATH:
        return _OVERRIDE_CORE_PATH, "fallback_unverified_flag"
    if env_path_str:
        return Path(env_path_str).resolve(), "fallback_unverified_env"
    if "core_path" in config and config["core_path"]:
        return Path(config["core_path"]).resolve(), "fallback_unverified_config"

    fallback = Path("/opt/stratum-core")
    return fallback.resolve(), "fallback_default"


def find_stratum_root() -> Path:
    """
    Locates the active Stratum-Core repository root directory dynamically.

    Returns:
        Path: The absolute path to the Stratum-Core directory.
    """
    root, _ = resolve_stratum_root_with_source()
    return root


def get_backup_dir() -> Path:
    """
    Dynamically determines the base backup storage directory.

    Priority:
    1. Environment variable: STRATUM_BACKUP_DIR
    2. Configuration file: backup_dir setting
    3. Default: Sibling directory to stratum-core named 'stratum-backups' (at the same level as stratum-core, not inside)
    4. Safe fallback: ~/stratum-backups (if parent directory is not writable)
    """
    env_dir = os.environ.get("STRATUM_BACKUP_DIR", "").strip()
    if env_dir:
        return Path(env_dir).resolve()

    config = load_stratum_config()
    if "backup_dir" in config and config["backup_dir"]:
        return Path(config["backup_dir"]).resolve()

    root = find_stratum_root()
    sibling_backup_dir = (root.parent / "stratum-backups").resolve()

    try:
        if sibling_backup_dir.exists():
            if os.access(sibling_backup_dir, os.W_OK):
                return sibling_backup_dir
        else:
            if os.access(root.parent, os.W_OK) or (hasattr(os, "geteuid") and os.geteuid() == 0):
                return sibling_backup_dir
    except Exception:
        pass

    # Non-root or restricted environment fallback
    return (get_user_home() / "stratum-backups").resolve()


def parse_env_file(filepath: Path) -> Dict[str, str]:
    """
    Safely parses a `.env` key-value configuration file without shell execution.

    Junior Study Note:
        Parsing without `eval` or `source` eliminates Shell Injection vulnerabilities.
    """
    env_data: Dict[str, str] = {}
    try:
        if not filepath.exists():
            return env_data

        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    key, val = line.split("=", 1)
                    key = key.strip()
                    val = val.strip()
                    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                        val = val[1:-1]
                    elif "#" in val:
                        val = val.split("#", 1)[0].strip()
                    env_data[key] = val
    except PermissionError:
        raise ConfigurationError(
            f"Permission denied reading '{filepath}'. "
            "The configuration file has restricted permissions (e.g. 600). "
            "Please run stratum with sudo: 'sudo stratum ...'"
        )
    return env_data


def get_database_env(root: Optional[Path] = None) -> Dict[str, str]:
    """Retrieves parsed database credentials and configuration."""
    root_path = root or find_stratum_root()
    env_file = root_path / "database" / ".env"
    return parse_env_file(env_file)



def generate_secure_password(length: int = 24) -> str:
    """
    Generates a cryptographically secure, shell-safe alphanumeric password
    reinforced with hardware microarchitectural jitter and HMAC-SHA512 entropy mixing.

    Junior Study Note:
        Characters are selected from an alphanumeric set plus safe punctuation (`-_`),
        avoiding single quotes (`'`), double quotes (`"`), backticks (``` ` ```), dollar signs (`$`),
        and backslashes (`\\`) that could cause shell or escaping edge cases.
    """
    try:
        from .entropy import generate_secure_secret_with_entropy
        sec, _ = generate_secure_secret_with_entropy(length=length, offline_mode=True)
        return sec
    except Exception:
        alphabet = string.ascii_letters + string.digits + "-_"
        while True:
            password = "".join(secrets.choice(alphabet) for _ in range(length))
            if (any(c.islower() for c in password)
                    and any(c.isupper() for c in password)
                    and any(c.isdigit() for c in password)
                    and any(c in "-_" for c in password)):
                return password


def sanitize_input_string(val: str, max_length: int = 64) -> str:
    """
    Strips dangerous control characters, newlines (CRLF), and truncates to max length.
    """
    if not val:
        return ""
    # Strip carriage returns, newlines, and null bytes (CRLF injection prevention)
    sanitized = re.sub(r"[\r\n\x00-\x1f\x7f-\x9f]", "", val.strip())
    return sanitized[:max_length]


def validate_slug(value: str, field_name: str = "identifier") -> str:
    """
    Validates a canonical Stratum organization or project slug against `^[a-z][a-z0-9-]{0,31}$`.

    Security Checks:
    1. Rejects empty values, null bytes, and path traversal characters (`/`, `\\`, `..`).
    2. Enforces lowercase DNS-safe canonical slug regex (`^[a-z][a-z0-9-]{0,31}$`).
    3. Rejects system-reserved namespaces.
    """
    if not value or not isinstance(value, str):
        raise TenantValidationError(f"{field_name.capitalize()} identifier cannot be empty.")

    if "\x00" in value or any(pt in value for pt in ["/", "\\", ".."]):
        raise TenantValidationError(
            f"Path traversal or illegal characters detected in {field_name} identifier: '{value}'."
        )

    clean = value.strip().lower()
    if not CANONICAL_SLUG_REGEX.match(clean):
        raise TenantValidationError(
            f"Invalid {field_name} slug '{value}'. Must match ^[a-z][a-z0-9-]{{0,31}}$ "
            "(1-32 chars, start with a-z, lowercase alphanumeric and hyphens only)."
        )

    if clean in RESERVED_NAMESPACES or clean.replace("-", "_") in RESERVED_NAMESPACES:
        raise TenantValidationError(
            f"Rejected reserved {field_name} identifier: '{clean}' is a system-reserved namespace."
        )

    return clean


def validate_tenant_identifier(org: str, service: str) -> str:
    """
    Validates and standardizes the tenant namespace pattern: `[org]_[service]`.

    Offensive & Defensive Security Checks:
    1. Enforces canonical slug regex `^[a-z][a-z0-9-]{0,31}$` on both `org` and `service`.
    2. Rejects path traversal (`/`, `\\`, `..`) and SQL/JS metacharacters.
    3. Prevents namespace collision with reserved system databases.
    4. Enforces the 63-character limit of PostgreSQL NAMEDATALEN & MongoDB identifiers.
    """
    org_slug = validate_slug(org, "organization")
    svc_slug = validate_slug(service, "service")

    clean_org = org_slug.replace("-", "_")
    clean_svc = svc_slug.replace("-", "_")
    db_name = f"{clean_org}_{clean_svc}"

    if len(db_name) > 63:
        raise TenantValidationError(
            f"Identifier '{db_name}' exceeds the maximum allowed length of 63 characters (length: {len(db_name)})."
        )

    return db_name


def validate_unique_org_upstream(upstream: str) -> str:
    """Validates a unique-org gatekeeper upstream alias against `^app-[a-z0-9][a-z0-9-]{0,48}$`."""
    if not upstream or not isinstance(upstream, str):
        raise TenantValidationError("Upstream alias cannot be empty.")
    clean = upstream.strip().lower()
    if not UNIQUE_ORG_UPSTREAM_REGEX.match(clean):
        raise TenantValidationError(
            f"Invalid unique-org upstream '{upstream}'. Must strictly match ^app-[a-z0-9][a-z0-9-]{{0,48}}$."
        )
    return clean


def validate_unique_org_port(port: Union[int, str]) -> int:
    """Validates that a unique-org upstream port belongs to the allowlisted application ports."""
    try:
        port_num = int(str(port).strip())
    except (TypeError, ValueError):
        raise TenantValidationError(f"Invalid port '{port}'. Must be an integer.")
    if port_num not in ALLOWED_UNIQUE_ORG_PORTS:
        allowed_str = ", ".join(str(p) for p in sorted(ALLOWED_UNIQUE_ORG_PORTS))
        raise TenantValidationError(
            f"Forbidden unique-org port '{port_num}'. Allowed application ports: {{{allowed_str}}}."
        )
    return port_num


def validate_cidr(cidr: str) -> str:
    """Validates an IPv4 or IPv6 CIDR subnet string."""
    if not cidr or not isinstance(cidr, str):
        raise TenantValidationError("CIDR subnet cannot be empty.")
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        return str(net)
    except ValueError as exc:
        raise TenantValidationError(f"Invalid CIDR subnet '{cidr}': {exc}")


def validate_cache_image(image: str, version: Optional[str] = None) -> Tuple[str, str]:
    """
    Validates `STRATUM_CACHE_IMAGE` and version against ADR-0005 (Valkey 8.1+, BSD-3-Clause).
    Rejects `:latest` tags and source-available Redis images.
    """
    if not image or not isinstance(image, str):
        raise ConfigurationError("STRATUM_CACHE_IMAGE cannot be empty.")
    raw_image = image.strip()
    if ":" in raw_image and version is None:
        repo_part, tag_part = raw_image.rsplit(":", 1)
    else:
        repo_part = raw_image
        tag_part = (version or DEFAULT_CACHE_VERSION).strip()

    repo_lower = repo_part.lower()
    if repo_lower in ("redis", "library/redis", "docker.io/library/redis") or repo_lower.endswith("/redis"):
        raise ConfigurationError(
            f"Unsupported cache image '{image}': Stratum migrated from Redis (RSALv2/SSPLv1) to Valkey "
            f"('{DEFAULT_CACHE_IMAGE}:{DEFAULT_CACHE_VERSION}', BSD-3-Clause, ADR-0005)."
        )
    if "valkey" not in repo_lower:
        raise ConfigurationError(
            f"Unsupported cache image '{image}'. Expected '{DEFAULT_CACHE_IMAGE}' (Valkey BSD-3-Clause)."
        )
    if not tag_part or tag_part.lower() == "latest":
        raise ConfigurationError(
            f"Unpinned ':latest' tag is prohibited for STRATUM_CACHE_IMAGE. Use a pinned version such as '{DEFAULT_CACHE_VERSION}'."
        )
    return repo_part, tag_part

def validate_domain(domain: str) -> str:
    """
    Validates and standardizes a domain name (FQDN or wildcard) according to RFC 1123.

    Security Checks:
    1. Rejects CRLF, spaces, semicolons, shell characters, directory traversal.
    2. Rejects hostnames exceeding 253 characters.
    3. Enforces valid DNS label characters (alphanumeric and hyphens, not leading/trailing).
    4. Supports wildcard domains (e.g., '*.example.com').

    Args:
        domain (str): Target domain name (e.g., 'latex.example.com', '*.icg.local').

    Returns:
        str: Sanitized, lowercase domain string.

    Raises:
        TenantValidationError: If the domain fails security or DNS format checks.
    """
    if not domain or not isinstance(domain, str):
        raise TenantValidationError("Domain name cannot be empty.")

    clean_domain = domain.strip().lower()

    # Prevent CRLF and shell injection
    if re.search(r"[\r\n\x00-\x1f\x7f-\x9f\s;`$\\'\"<>]", clean_domain):
        raise TenantValidationError(
            f"Invalid characters in domain name: '{domain}'. Metacharacters and whitespace are prohibited."
        )

    if len(clean_domain) > 253:
        raise TenantValidationError(
            f"Domain name exceeds the maximum allowed length of 253 characters (length: {len(clean_domain)})."
        )

    # Check for wildcard prefix
    check_domain = clean_domain
    if check_domain.startswith("*."):
        check_domain = check_domain[2:]

    # Validate DNS labels
    labels = check_domain.split(".")
    if not labels or any(not label for label in labels):
        raise TenantValidationError(
            f"Malformed domain name '{domain}'. Empty labels are prohibited."
        )

    label_regex = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
    for label in labels:
        if not label_regex.match(label):
            raise TenantValidationError(
                f"Invalid DNS label '{label}' in domain '{domain}'. Must be 1-63 alphanumeric chars or hyphens."
            )

    return clean_domain


def validate_target(target: str) -> str:
    """
    Validates and normalizes an upstream proxy target address (host:port).

    Security Checks:
    1. Rejects CRLF, spaces, semicolons, shell metacharacters.
    2. Strips protocol prefixes ('http://', 'https://') if present.
    3. Validates valid hostname/IP and port range (1-65535).

    Args:
        target (str): Target address (e.g., 'overleaf:80', '127.0.0.1:8080').

    Returns:
        str: Sanitized target in 'host:port' format.

    Raises:
        TenantValidationError: If target syntax or port is invalid.
    """
    if not target or not isinstance(target, str):
        raise TenantValidationError("Target address cannot be empty.")

    clean_target = target.strip()
    if clean_target.startswith("http://"):
        clean_target = clean_target[7:]
    elif clean_target.startswith("https://"):
        clean_target = clean_target[8:]

    clean_target = clean_target.rstrip("/")

    # Prevent CRLF and shell injection
    if re.search(r"[\r\n\x00-\x1f\x7f-\x9f\s;`$\\'\"<>]", clean_target):
        raise TenantValidationError(
            f"Invalid characters in upstream target: '{target}'. Metacharacters are prohibited."
        )

    if ":" in clean_target:
        host_part, port_part = clean_target.rsplit(":", 1)
        if not port_part.isdigit() or not (1 <= int(port_part) <= 65535):
            raise TenantValidationError(
                f"Invalid port '{port_part}' in target '{target}'. Must be an integer between 1 and 65535."
            )
    else:
        host_part = clean_target
        port_part = "80"
        clean_target = f"{host_part}:{port_part}"

    # Validate host part
    if not re.match(r"^[a-zA-Z0-9_.-]+$", host_part):
        raise TenantValidationError(
            f"Invalid hostname/IP '{host_part}' in target '{target}'."
        )

    # Block cloud metadata / core DMZ pivoting endpoints
    host_lower = host_part.lower()
    if host_lower.startswith("169.254.") or host_lower.startswith("stratum-database-") or host_lower.startswith("stratum-gateway-") or host_lower == "stratum-apps-gatekeeper":
        raise TenantValidationError(
            f"Forbidden target '{host_part}': cloud metadata and core DMZ infrastructure hosts cannot be exposed as ingress targets."
        )

    return clean_target


def resolve_org_template_dir() -> Optional[Path]:
    """Finds a sibling or nearby `stratum-org` template repository if available."""
    candidates: List[Path] = []
    try:
        core_root = find_stratum_root()
        candidates.append((core_root.parent / "stratum-org").resolve())
    except Exception:
        pass

    try:
        package_file = Path(__file__).resolve()
        for parent_depth in (3, 2):
            if len(package_file.parents) > parent_depth:
                candidates.append((package_file.parents[parent_depth] / "stratum-org").resolve())
    except Exception:
        pass

    cwd = Path.cwd().resolve()
    candidates.extend([
        (cwd / "stratum-org").resolve(),
        (cwd.parent / "stratum-org").resolve(),
    ])

    for candidate in candidates:
        if is_valid_org_dir(candidate):
            return candidate
    return None


def is_valid_org_dir(candidate: Path) -> bool:
    """
    Verifies whether a candidate path represents a valid Stratum organization island ('stratum-org').
    Checks for the presence of docker-compose.yml or nginx/conf.d or nginx/nginx.conf.
    """
    try:
        if not candidate.is_dir():
            return False
        has_compose = (candidate / "docker-compose.yml").is_file()
        has_nginx_conf = (candidate / "nginx" / "nginx.conf").is_file()
        has_conf_d = (candidate / "nginx" / "conf.d").is_dir()
        return (has_compose and has_nginx_conf) or has_conf_d or (has_compose and (candidate / "nginx").is_dir())
    except Exception:
        return False


def resolve_org_dir(org: str, explicit_path: Optional[Union[str, Path]] = None) -> Tuple[Path, str]:
    """
    Dynamically discovers and resolves the organization island ('stratum-org') directory.

    Resolution Priority:
    1. Explicit runtime argument ('--org-dir' / '-d').
    2. Configuration profile ('~/.config/stratum/config.json' -> 'org_paths[org]', 'org_dir_<org>').
    3. Production convention: '/opt/{ORG}/stratum-org', '/opt/{org}/stratum-org', '/srv/{ORG}/stratum-org'.
    4. Sibling repository discovery ('../stratum-org', 'package_parent/stratum-org').
    5. CWD & relative subdirectories ('./stratum-org', '../stratum-org', './{org}/stratum-org').
    6. Default unverified fallback path: '/opt/{ORG}/stratum-org'.

    Args:
        org (str): Organization identifier (e.g., 'ICG', 'SGPT', 'isora').
        explicit_path (Optional[Union[str, Path]]): Path explicitly provided by CLI flag.

    Returns:
        Tuple[Path, str]: The resolved Path and a string describing the resolution source.
    """
    clean_org = org.strip()
    if "\x00" in clean_org or any(pt in clean_org for pt in ("/", "\\", "..")):
        raise TenantValidationError(f"Path traversal detected in organization identifier: '{org}'.")
    clean_org_lower = clean_org.lower()
    clean_org_upper = clean_org.upper()

    # 1. Explicit CLI argument
    if explicit_path:
        explicit_candidate = Path(explicit_path).resolve()
        if is_valid_org_dir(explicit_candidate):
            return explicit_candidate, "cli_argument"
        elif explicit_candidate.is_dir():
            return explicit_candidate, "cli_argument_unverified_structure"
        else:
            return explicit_candidate, "cli_argument_not_found"

    # 2. Configuration file resolution
    config = load_stratum_config()
    # Check org_paths dictionary
    org_paths = config.get("org_paths", {})
    if isinstance(org_paths, dict):
        for key in (clean_org, clean_org_lower, clean_org_upper):
            if key in org_paths and org_paths[key]:
                candidate = Path(org_paths[key]).resolve()
                if is_valid_org_dir(candidate):
                    return candidate, "config_file_org_paths"

    # Check key org_dir_<org>
    config_key = f"org_dir_{clean_org_lower}"
    if config_key in config and config[config_key]:
        candidate = Path(config[config_key]).resolve()
        if is_valid_org_dir(candidate):
            return candidate, "config_file_org_key"

    # Check org_base_dir setting
    if "org_base_dir" in config and config["org_base_dir"]:
        base_dir = Path(config["org_base_dir"]).resolve()
        for variant in (clean_org_upper, clean_org, clean_org_lower):
            candidate = base_dir / variant / "stratum-org"
            if is_valid_org_dir(candidate):
                return candidate.resolve(), "config_base_dir"
            candidate_direct = base_dir / variant
            if is_valid_org_dir(candidate_direct):
                return candidate_direct.resolve(), "config_base_dir_direct"

    # 3. Production convention paths (/opt/<ORG>/stratum-org, /srv/<ORG>/stratum-org)
    for root_dir in [Path("/opt"), Path("/srv")]:
        for org_name in [clean_org_upper, clean_org, clean_org_lower]:
            candidate = root_dir / org_name / "stratum-org"
            if is_valid_org_dir(candidate):
                return candidate.resolve(), "production_convention"
            candidate_direct = root_dir / org_name
            if is_valid_org_dir(candidate_direct):
                return candidate_direct.resolve(), "production_convention_direct"

    # Check sibling with org name: <parent>/<org>/stratum-org and <parent>/stratum-orgs/<org>/stratum-org
    try:
        core_root = find_stratum_root()
        for org_name in [clean_org_upper, clean_org, clean_org_lower]:
            sub_sibling = (core_root.parent / org_name / "stratum-org").resolve()
            if is_valid_org_dir(sub_sibling):
                return sub_sibling, "sibling_org_subdirectory"
            orgs_sub = (core_root.parent / "stratum-orgs" / org_name / "stratum-org").resolve()
            if is_valid_org_dir(orgs_sub):
                return orgs_sub, "sibling_orgs_subdirectory"

        sibling_candidate = (core_root.parent / "stratum-org").resolve()
        if is_valid_org_dir(sibling_candidate):
            return sibling_candidate, "sibling_auto_discovery"
    except Exception:
        pass

    # Check relative to package location
    try:
        package_file = Path(__file__).resolve()
        for parent_depth in [3, 2]:
            if len(package_file.parents) > parent_depth:
                pkg_sibling = (package_file.parents[parent_depth] / "stratum-org").resolve()
                if is_valid_org_dir(pkg_sibling):
                    return pkg_sibling, "package_sibling_auto_discovery"
    except Exception:
        pass

    # 5. Current Working Directory and relative subdirectories
    cwd = Path.cwd().resolve()
    for variant in [clean_org_upper, clean_org, clean_org_lower]:
        cwd_org_sub = (cwd / variant / "stratum-org").resolve()
        if is_valid_org_dir(cwd_org_sub):
            return cwd_org_sub, "cwd_org_subdirectory"

    cwd_sub = (cwd / "stratum-org").resolve()
    if is_valid_org_dir(cwd_sub):
        return cwd_sub, "cwd_subdirectory"

    if is_valid_org_dir(cwd):
        return cwd, "cwd"

    # Parent directory of cwd
    parent_sub = (cwd.parent / "stratum-org").resolve()
    if is_valid_org_dir(parent_sub):
        return parent_sub, "cwd_parent_sibling"

    # 6. Fallback default convention
    fallback = Path(f"/opt/{clean_org_upper}/stratum-org").resolve()
    return fallback, "fallback_convention"
