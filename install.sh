#!/usr/bin/env bash
# ============================================================================
# STRATUM-CLI — Senior Enterprise Platform Installer
# ============================================================================
# Features:
# - Zero-touch sibling directory discovery (../stratum-core)
# - Sibling backup directory default (../stratum-backups) with custom override
# - Automatic safety backup of existing binary and configuration before upgrade
# - Automated rollback fallback if replacement encounters an error
# - Interactive path prompt with structure validation (database/ & dmz/)
# - Non-interactive / CI/CD automation support (-y, --core-path, --backup-dir, --install-dir)
# - Non-root installation support (e.g. INSTALL_DIR=~/.local/bin)
# - Dual persistence: Config JSON + wrapper environment export
# ============================================================================

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
CHOSEN_CORE_PATH="${STRATUM_CORE_PATH:-}"
CHOSEN_BACKUP_DIR="${STRATUM_BACKUP_DIR:-}"
NON_INTERACTIVE=false

TARGET_BACKUP=""
CONFIG_BACKUP=""

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  -c, --core-path PATH    Explicit path to Stratum-Core directory
  -b, --backup-dir PATH   Explicit directory for tenant database backups
  -d, --install-dir PATH  Directory to install the 'stratum' binary (default: /usr/local/bin)
  -y, --yes               Run non-interactively without user prompts
  -h, --help              Show this help message
EOF
    exit 0
}

# Parse command line options
while [[ $# -gt 0 ]]; do
    case "$1" in
        -c|--core-path)
            CHOSEN_CORE_PATH="$2"
            shift 2
            ;;
        -b|--backup-dir)
            CHOSEN_BACKUP_DIR="$2"
            shift 2
            ;;
        -d|--install-dir)
            INSTALL_DIR="$2"
            shift 2
            ;;
        -y|--yes)
            NON_INTERACTIVE=true
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "[-] Unknown option: $1" >&2
            usage
            ;;
    esac
done

echo "===================================================================="
echo " Stratum-CLI Enterprise Orchestrator Installer"
echo "===================================================================="

# 1. Verify Python 3 presence
if ! command -v python3 &>/dev/null; then
    echo "[-] Error: python3 is required but not installed." >&2
    exit 1
fi

PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "[+] Detected Python version: ${PY_VER}"

# Helper to validate Stratum-Core structure
is_valid_core() {
    local target="$1"
    if [[ -d "${target}" && -f "${target}/database/docker-compose.yml" && -f "${target}/dmz/docker-compose.yml" ]]; then
        return 0
    fi
    return 1
}

# 2. Sibling directory discovery for Stratum-Core
SIBLING_DIR="$(cd "${REPO_DIR}/.." && pwd)/stratum-core"

if [[ -z "${CHOSEN_CORE_PATH}" ]]; then
    if [[ "${NON_INTERACTIVE}" == "true" || ! -t 0 ]]; then
        # Automated non-interactive mode
        if is_valid_core "${SIBLING_DIR}"; then
            CHOSEN_CORE_PATH="${SIBLING_DIR}"
            echo "[+] Auto-selected sibling core directory: ${CHOSEN_CORE_PATH}"
        elif is_valid_core "/opt/stratum-core"; then
            CHOSEN_CORE_PATH="/opt/stratum-core"
            echo "[+] Auto-selected standard core directory: ${CHOSEN_CORE_PATH}"
        else
            CHOSEN_CORE_PATH="/opt/stratum-core"
            echo "[!] Warning: No verified stratum-core found. Falling back to default: ${CHOSEN_CORE_PATH}"
        fi
    else
        # Interactive mode
        if is_valid_core "${SIBLING_DIR}"; then
            echo ""
            echo "[?] Stratum-Core was detected in the sibling directory:"
            echo "    --> ${SIBLING_DIR}"
            read -r -p "    Do you want to use this path? [Y/n]: " answer
            answer="${answer:-Y}"
            if [[ "${answer}" =~ ^[Yy]$ ]]; then
                CHOSEN_CORE_PATH="${SIBLING_DIR}"
            fi
        fi

        while [[ -z "${CHOSEN_CORE_PATH}" ]]; do
            echo ""
            read -r -p "[?] Enter the absolute path to Stratum-Core [/opt/stratum-core]: " input_path
            input_path="${input_path:-/opt/stratum-core}"
            
            # Expand tilde if present
            input_path="${input_path/#\~/$HOME}"

            if is_valid_core "${input_path}"; then
                CHOSEN_CORE_PATH="$(cd "${input_path}" && pwd)"
                echo "[+] Verified Stratum-Core directory: ${CHOSEN_CORE_PATH}"
            else
                echo "[!] Warning: '${input_path}' does not contain 'database/docker-compose.yml' or 'dmz/docker-compose.yml'."
                read -r -p "    Use this path anyway? [y/N]: " force_answer
                if [[ "${force_answer}" =~ ^[Yy]$ ]]; then
                    CHOSEN_CORE_PATH="${input_path}"
                fi
            fi
        done
    fi
fi

# Resolve absolute path for Stratum-Core if valid
if [[ -d "${CHOSEN_CORE_PATH}" ]]; then
    CHOSEN_CORE_PATH="$(cd "${CHOSEN_CORE_PATH}" && pwd)"
fi

echo "[+] Stratum-Core path configured to: ${CHOSEN_CORE_PATH}"

# 3. Resolve and configure Backup Directory
DEFAULT_BACKUP_DIR="$(cd "${CHOSEN_CORE_PATH}/.." && pwd)/stratum-backups"

if [[ -z "${CHOSEN_BACKUP_DIR}" ]]; then
    if [[ "${NON_INTERACTIVE}" == "true" || ! -t 0 ]]; then
        CHOSEN_BACKUP_DIR="${DEFAULT_BACKUP_DIR}"
        echo "[+] Auto-selected sibling backup directory: ${CHOSEN_BACKUP_DIR}"
    else
        echo ""
        echo "[?] Base directory for tenant database backups:"
        echo "    (Default is sibling to stratum-core: ${DEFAULT_BACKUP_DIR})"
        read -r -p "    Enter path or press Enter for default [${DEFAULT_BACKUP_DIR}]: " input_bk
        input_bk="${input_bk:-${DEFAULT_BACKUP_DIR}}"
        input_bk="${input_bk/#\~/$HOME}"
        CHOSEN_BACKUP_DIR="${input_bk}"
    fi
fi

echo "[+] Tenant backup directory configured to: ${CHOSEN_BACKUP_DIR}"

# 4. Determine permissions & target directories
TARGET="${INSTALL_DIR}/stratum"
SUDO_CMD=""

# Expand tilde in INSTALL_DIR if present
INSTALL_DIR="${INSTALL_DIR/#\~/$HOME}"

# Test write permissions on the nearest existing parent directory
check_target_dir="${INSTALL_DIR}"
while [[ ! -d "${check_target_dir}" && "${check_target_dir}" != "/" && "${check_target_dir}" != "." ]]; do
    check_target_dir="$(dirname "${check_target_dir}")"
done

if [[ ! -w "${check_target_dir}" && "${EUID:-$(id -u)}" -ne 0 ]]; then
    if command -v sudo &>/dev/null; then
        SUDO_CMD="sudo"
    else
        echo "[-] Error: Target directory '${INSTALL_DIR}' is not writable and 'sudo' is unavailable." >&2
        echo "    Tip: Run with INSTALL_DIR=~/.local/bin to install in user space." >&2
        exit 1
    fi
fi

if [[ "${EUID:-$(id -u)}" -eq 0 || -n "${SUDO_CMD}" ]]; then
    CONFIG_DIR="/etc/stratum"
    CONFIG_FILE="${CONFIG_DIR}/config.json"
else
    CONFIG_DIR="${HOME}/.config/stratum"
    CONFIG_FILE="${CONFIG_DIR}/config.json"
fi

# Ensure parent directories exist
${SUDO_CMD} mkdir -p "${INSTALL_DIR}"
${SUDO_CMD} mkdir -p "${CONFIG_DIR}"

# 5. Safety Backups of Existing Version Before Replacement
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"

if [[ -f "${TARGET}" ]]; then
    TARGET_BACKUP="${TARGET}.bak.${TIMESTAMP}"
    echo "[+] Previous binary detected. Creating safety backup..."
    ${SUDO_CMD} cp "${TARGET}" "${TARGET_BACKUP}"
    echo "    --> Binary backup saved: ${TARGET_BACKUP}"
fi

if [[ -f "${CONFIG_FILE}" ]]; then
    CONFIG_BACKUP="${CONFIG_FILE}.bak.${TIMESTAMP}"
    echo "[+] Previous config detected. Creating safety backup..."
    ${SUDO_CMD} cp "${CONFIG_FILE}" "${CONFIG_BACKUP}"
    echo "    --> Config backup saved: ${CONFIG_BACKUP}"
fi

# Rollback trap if writing new files fails
rollback_on_failure() {
    local exit_code=$?
    echo "" >&2
    echo "[-] Error encountered during installation (Exit code: ${exit_code})." >&2
    echo "[-] Executing automatic fallback rollback to previous version..." >&2

    if [[ -n "${TARGET_BACKUP}" && -f "${TARGET_BACKUP}" ]]; then
        ${SUDO_CMD} cp "${TARGET_BACKUP}" "${TARGET}"
        echo "    [+] Restored previous binary from ${TARGET_BACKUP}" >&2
    fi
    if [[ -n "${CONFIG_BACKUP}" && -f "${CONFIG_BACKUP}" ]]; then
        ${SUDO_CMD} cp "${CONFIG_BACKUP}" "${CONFIG_FILE}"
        echo "    [+] Restored previous config from ${CONFIG_BACKUP}" >&2
    fi
    exit ${exit_code}
}

trap rollback_on_failure ERR

# 6. Write Configuration JSON
echo "[+] Writing configuration profile to ${CONFIG_FILE}..."
${SUDO_CMD} tee "${CONFIG_FILE}" > /dev/null <<EOF
{
  "core_path": "${CHOSEN_CORE_PATH}",
  "backup_dir": "${CHOSEN_BACKUP_DIR}"
}
EOF
${SUDO_CMD} chmod 644 "${CONFIG_FILE}"

# 7. Create Global Executable Wrapper
echo "[+] Creating wrapper script at ${TARGET}..."
${SUDO_CMD} tee "${TARGET}" > /dev/null <<EOF
#!/usr/bin/env bash
export STRATUM_CORE_PATH="\${STRATUM_CORE_PATH:-${CHOSEN_CORE_PATH}}"
export STRATUM_BACKUP_DIR="\${STRATUM_BACKUP_DIR:-${CHOSEN_BACKUP_DIR}}"
PYTHONPATH="${REPO_DIR}:\${PYTHONPATH:-}" exec python3 -m stratum_cli.cli "\$@"
EOF

${SUDO_CMD} chmod +x "${TARGET}"

# Disable error trap upon successful installation
trap - ERR

echo "===================================================================="
echo "[+] Stratum-CLI successfully installed to ${TARGET}!"
echo "--------------------------------------------------------------------"
echo "  Binary Wrapper  : ${TARGET}"
echo "  Stratum Core    : ${CHOSEN_CORE_PATH}"
echo "  Backup Storage  : ${CHOSEN_BACKUP_DIR}"
echo "  Configuration   : ${CONFIG_FILE}"
if [[ -n "${TARGET_BACKUP}" ]]; then
    echo "  Previous Backup : ${TARGET_BACKUP}"
fi
echo "--------------------------------------------------------------------"
echo " Verify installation:"
echo "   $ stratum config show"
echo "   $ stratum doctor"
echo "===================================================================="
