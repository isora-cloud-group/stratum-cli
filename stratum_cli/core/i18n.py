"""
Stratum CLI - Internationalization (i18n) & Localization Engine
===============================================================

Educational Overview:
---------------------
This module provides lightweight, zero-dependency localization support.
Language selection is resolved using the following precedence order:
1. Explicit CLI argument: `--lang es` or `--lang en`
2. Environment variable: `STRATUM_LANG=es`
3. Persistent configuration file: `default_lang` in config.json
4. Operating system locale: `LC_ALL` or `LANG` (e.g., `es_CO.UTF-8` -> `es`)
5. Fallback default: English (`en`)
"""

import os
import locale
from typing import Dict, Any


_RUNTIME_OVERRIDE_LANG = None

# Catalog of localized strings
TRANSLATIONS: Dict[str, Dict[str, str]] = {
    "en": {
        # General & CLI
        "cli_desc": "Stratum CLI - Autonomous Multi-Tenant Persistence & Lifecycle Orchestrator",
        "cli_epilog": "----------------------------------------------------------------------------\n  Stratum Sovereign Architecture | Isolation by Design\n  Architect: Sandra Gabriela Puerto Torres (SGPT) | Isora Cloud Group\n  https://github.com/sandra-puerto | https://www.linkedin.com/in/sandra-puerto/\n----------------------------------------------------------------------------",
        "platform_footer": "----------------------------------------------------------------------------\n  Stratum Sovereign Architecture | Isolation by Design\n  Architect: Sandra Gabriela Puerto Torres (SGPT) | Isora Cloud Group\n  https://github.com/sandra-puerto | https://www.linkedin.com/in/sandra-puerto/\n----------------------------------------------------------------------------",
        "lang_help": "Override CLI language (en, es)",
        "arg_core_path": "Override path to Stratum-Core repository root",

        # Commands descriptions
        "cmd_org": "Sovereign organization island lifecycle management",
        "cmd_org_create": "Initialize an organization island directory and Valkey .env secrets",
        "cmd_org_delete": "Deprovision an organization island (Compose down, networks, volumes)",
        "cmd_db": "Database & multi-tenant persistence provisioning",
        "cmd_db_create": "Create an isolated tenant database & dedicated <org>_<service> role",
        "cmd_db_drop": "Drop an isolated tenant database and dedicated <org>_<service> role",
        "cmd_db_rotate": "Rotate password for an existing <org>_<service> database role",
        "cmd_db_list": "List all registered persistence engine providers",
        "cmd_route": "Organization ingress, reverse proxy & unique-org gatekeeper routing",
        "cmd_route_add": "Provision or update a modular virtual host route in stratum-org",
        "cmd_route_list": "List all registered ingress routes for an organization",
        "cmd_route_remove": "Remove an ingress route and reload Nginx boundary router",
        "cmd_route_reload": "Test configuration syntax and hot-reload Nginx boundary router",
        "cmd_route_unique_org": "Validate and emit NPM gatekeeper headers for unique-org apps",
        "cmd_bk": "Isolated tenant database backup & dump",
        "cmd_status": "Inspect platform health and running container topology",
        "cmd_doctor": "Run system diagnostics, network isolation checks, and security audit",
        "cmd_config": "Manage persistent CLI configuration and path topology",
        "cmd_config_show": "Display current configuration parameters and resolved paths",
        "cmd_config_set": "Set a persistent configuration parameter (e.g. core_path)",
        "cmd_config_get": "Retrieve the current value of a configuration parameter",
        "cmd_secret": "Generate high-entropy cryptographic secrets and passwords",

        # Arguments
        "arg_org": "Organization slug (e.g., 'sgpt', 'isora'; ^[a-z][a-z0-9-]{0,31}$)",
        "arg_service": "Service slug (e.g., 'overleaf', 'nextcloud'; ^[a-z][a-z0-9-]{0,31}$)",
        "arg_project": "Unique-org project slug (produces upstream alias app-<project>)",
        "arg_engine": "Persistence engine (default: mongo)",
        "arg_password": "Custom password via CLI arg (insecure; prefer --password-stdin or auto-gen)",
        "arg_password_stdin": "Read custom password securely from standard input (avoids ps leaks)",
        "arg_rotate_password": "Rotate password if the <org>_<service> role already exists",
        "arg_with_db_admin": "Grant MongoDB dbAdmin role on the tenant database (omitted by default)",
        "arg_dry_run": "Preview actions and validate inputs without applying changes",
        "arg_yes": "Confirm destructive operations non-interactively",
        "arg_valkey_password": "Explicit Valkey password (optional; auto-generated offline by default)",
        "arg_tunnel_subnet": "CIDR subnet for the tenant ingress network (e.g., 172.31.10.0/28)",
        "arg_domain": "Public or internal domain/hostname (e.g., 'latex.icg.com', 'docs.local')",
        "arg_target": "Internal target upstream address:port (default: '<service>:80')",
        "arg_push_target": "Optional Nextcloud notify_push upstream address:port for /push WebSockets",
        "arg_ingress_subnet": "Optional CIDR allowed to reach HTTP :80 (adds allow/deny all)",
        "arg_no_websocket": "Disable WebSocket upgrade headers (enabled by default)",
        "arg_max_body": "Maximum client request body size (default: '100M')",
        "arg_org_dir": "Explicit path to the organization island (stratum-org) directory",
        "arg_no_reload": "Save configuration file without testing or reloading Nginx container",
        "arg_unique_port": "Application port inside stratum_applications (allowlist: 80, 3000, 7867, 8000, 8080)",
        "arg_unique_check": "Verify that app-<project> alias is registered on stratum_applications",
        "arg_live_probes": "Run live DNS and gatekeeper HTTP 403/400 probes against running containers",
        "arg_output_dir": "Target backup directory (default: dynamically resolved based on environment)",
        "arg_config_key": "Configuration setting name (core_path, backup_dir, default_lang)",
        "arg_config_value": "Configuration setting value",
        "arg_secret_length": "Length of the generated secret (default: 32)",
        "arg_secret_count": "Number of secrets to generate (default: 1)",
        "arg_secret_quiet": "Print only the raw secret strings without decoration",
        "arg_secret_offline": "Force offline local physical entropy only (default behavior for OpSec)",
        "arg_secret_atmospheric": "Opt in to external Open-Meteo atmospheric chaos sampling",
        "secret_banner_title": "STRATUM CRYPTOGRAPHIC SECRETS & REAL ENTROPY HARVESTER",
        "secret_entropy_header": "[~] Physical & Environmental Entropy Sources:",
        "secret_weather_label": "* Atmospheric Chaos :",
        "secret_weather_offline": "[Offline/Bypassed] Local physical hardware fallback active",
        "secret_network_jitter": "* Network Transit   : {ms:.1f} ms packet propagation jitter",
        "secret_cpu_jitter": "* Hardware Jitter   : {cycles:,} CPU cycles (delta {variance:,} ns clock variance)",
        "secret_kernel_pool": "* Kernel CSPRNG     : CryptGenRandom / /dev/urandom ({bits}-bit pool)",
        "secret_sponge_label": "* Entropy Sponge    : HMAC-SHA512 digest ({bytes:,} raw physical bytes processed)",
        "secret_ready_note": "[+] Shell-safe characters (a-z, A-Z, 0-9, -, _). Ready for .env files.",

        # Organization Messages
        "org_create_title": "[+] STRATUM ORGANIZATION ISLAND INITIALIZED",
        "org_delete_title": "[+] STRATUM ORGANIZATION ISLAND DEPROVISIONED",

        # Provisioning & DB Messages
        "db_cli_password_warn": "[!] Security Warning: Passing passwords via -p/--password exposes secrets in process lists and shell history. Prefer --password-stdin or auto-generation.",
        "prov_success_title": "[+] STRATUM MULTI-TENANT PROVISIONING SUCCESSFUL ({engine})",
        "prov_exists_title": "[=] STRATUM TENANT ALREADY PROVISIONED ({engine} — IDEMPOTENT)",
        "prov_rotated_title": "[+] STRATUM TENANT PASSWORD ROTATED ({engine})",
        "prov_dry_run_title": "[DRY-RUN] STRATUM DATABASE OPERATION PREVIEW ({engine})",
        "prov_org": "  Organization ....... : {org}",
        "prov_service": "  Service ............ : {service}",
        "prov_db": "  Tenant Database .... : {db}",
        "prov_user": "  Application Role ... : {user}",
        "prov_password": "  Password ........... : {password}",
        "prov_proxy": "  Boundary Proxy ..... : {host}:{port}",
        "prov_uri_header": "  Connection URI:",
        "prov_env_header": "  Copy-Paste for Tenant .env file:",

        # Route Messages
        "route_success_title": "[+] STRATUM INGRESS ROUTE CONFIGURED SUCCESSFULLY",

        # Backup Messages
        "bk_success_title": "[+] STRATUM TENANT BACKUP COMPLETED ({engine})",
        "bk_artifact": "  Artifact ........... : {file}",
        "bk_size": "  Archive Size ....... : {size} KB",
        "bk_error": "[-] Backup Error: {err}",

        # Config Messages
        "cfg_title": " STRATUM PLATFORM CONFIGURATION & PATH TOPOLOGY",
        "cfg_active_file": "Active Config File",
        "cfg_target_file": "Target Config File",
        "cfg_none_auto": "None (using auto-discovery & env defaults)",
        "cfg_core_path": "Stratum-Core Root",
        "cfg_source": "Resolution Source",
        "cfg_core_valid": "Structure Integrity",
        "cfg_backup_dir": "Default Backup Dir",
        "cfg_lang": "Active Language",
        "cfg_set_success": "[+] Configuration updated: '{key}' = '{value}'\n  Saved to: {file}",

        # Doctor Diagnostics
        "doc_title": " STRATUM PLATFORM DIAGNOSTICS & SYSTEM DOCTOR",
        "doc_pass": "[PASS]",
        "doc_warn": "[WARN]",
        "doc_fail": "[FAIL]",
        "doc_info": "[INFO]",
        "doc_docker_ok": "Docker Daemon: Responsive and accessible.",
        "doc_docker_fail": "Docker Daemon: Not running or current user lacks docker privileges.",
        "doc_root_ok": "Stratum Core Root: Located at '{root}' (source: {source}).",
        "doc_root_warn": "Stratum Core Root: Not found in sibling or standard paths. Run 'stratum config set core_path <path>' or set STRATUM_CORE_PATH.",
        "doc_cfg_ok": "Configuration Profile: Loaded from '{file}'.",
        "doc_cfg_auto": "Configuration Profile: No config file found. Using zero-config auto-discovery.",
        "doc_dmz_ok": "Shared DMZ Network: 'stratum_dmz' is active (internal: true).",
        "doc_dmz_warn": "Shared DMZ Network: 'stratum_dmz' not found.",
        "doc_dmz_fail": "Shared DMZ Network: 'stratum_dmz' inspection failed or missing internal:true.",
        "doc_overcommit_ok": "Kernel Overcommit: vm.overcommit_memory is tuned to '1'.",
        "doc_overcommit_warn": "Kernel Overcommit: vm.overcommit_memory is '{val}' (recommended: '1' for Valkey/Redis RESP workloads).",
        "doc_overcommit_skip": "Kernel Overcommit: Not a Linux host (skipping /proc check).",
        "doc_perm_ok": "File Permissions: Secret .env files are restricted (0600/0400).",
        "doc_perm_warn": "Permissions: '{file}' has permissions {mode} (recommended: chmod 600).",
        "doc_bk_dir_ok": "Backup Directory: '{path}' is writable.",
        "doc_bk_dir_warn": "Backup Directory: '{path}' does not exist yet (will be auto-created).",
        "doc_bk_dir_fail": "Backup Directory: Permission denied writing to '{path}'.",
        "doc_summary": " Diagnostic Summary: {passed} passed, {failed} failed, {info} info ({total} total).",

        # Status Messages
        "status_title": " STRATUM-CORE - PLATFORM STATUS & HEALTH OVERVIEW",
        "status_col_role": "COMPONENT / ROLE",
        "status_col_container": "CONTAINER NAME",
        "status_col_health": "STATUS",
    },

    "es": {
        # General & CLI
        "cli_desc": "Stratum CLI - Orquestador de Persistencia y Ciclo de Vida Multi-Inquilino",
        "cli_epilog": "----------------------------------------------------------------------------\n  Arquitectura Soberana Stratum | Aislamiento por Diseño\n  Autora: Sandra Gabriela Puerto Torres (SGPT) | Isora Cloud Group\n  https://github.com/sandra-puerto | https://www.linkedin.com/in/sandra-puerto/\n----------------------------------------------------------------------------",
        "platform_footer": "----------------------------------------------------------------------------\n  Arquitectura Soberana Stratum | Aislamiento por Diseño\n  Autora: Sandra Gabriela Puerto Torres (SGPT) | Isora Cloud Group\n  https://github.com/sandra-puerto | https://www.linkedin.com/in/sandra-puerto/\n----------------------------------------------------------------------------",
        "lang_help": "Cambiar idioma de la terminal (en, es)",
        "arg_core_path": "Sobrescribir ruta al repositorio Stratum-Core",

        # Commands descriptions
        "cmd_org": "Gestión del ciclo de vida de islas de organización soberanas",
        "cmd_org_create": "Inicializa el directorio de organización y secretos .env de Valkey",
        "cmd_org_delete": "Desaprovisiona una isla de organización (Compose down, redes, volúmenes)",
        "cmd_db": "Aprovisionamiento de bases de datos y persistencia multi-empresa",
        "cmd_db_create": "Crea una base de datos aislada y rol dedicado <org>_<servicio>",
        "cmd_db_drop": "Elimina una base de datos aislada y su rol dedicado <org>_<servicio>",
        "cmd_db_rotate": "Rota la contraseña de un rol de base de datos <org>_<servicio> existente",
        "cmd_db_list": "Lista todos los motores de persistencia registrados",
        "cmd_route": "Gestión de rutas de ingreso, proxy inverso y portero unique-org",
        "cmd_route_add": "Aprovisiona o actualiza una ruta de virtual host en stratum-org",
        "cmd_route_list": "Lista todas las rutas de ingreso registradas para una organización",
        "cmd_route_remove": "Elimina una ruta de ingreso y recarga el router Nginx de frontera",
        "cmd_route_reload": "Prueba la sintaxis de configuración y recarga Nginx sin caída de servicio",
        "cmd_route_unique_org": "Valida y genera cabeceras NPM para apps en modo unique-org",
        "cmd_bk": "Copia de seguridad y volcado aislado de base de datos",
        "cmd_status": "Inspecciona la salud y topología de los contenedores en ejecución",
        "cmd_doctor": "Ejecuta diagnóstico del sistema, aislamiento de red y auditoría de seguridad",
        "cmd_config": "Administra la configuración persistente del CLI y la topología de rutas",
        "cmd_config_show": "Muestra los parámetros de configuración actuales y rutas resueltas",
        "cmd_config_set": "Establece un parámetro de configuración persistente (ej. core_path)",
        "cmd_config_get": "Obtiene el valor actual de un parámetro de configuración",
        "cmd_secret": "Generar contraseñas y secretos criptográficos de alta entropía",

        # Arguments
        "arg_org": "Slug de la organización/empresa (ej., 'sgpt', 'isora'; ^[a-z][a-z0-9-]{0,31}$)",
        "arg_service": "Slug del servicio/aplicación (ej., 'overleaf', 'nextcloud'; ^[a-z][a-z0-9-]{0,31}$)",
        "arg_project": "Slug del proyecto unique-org (genera alias app-<proyecto>)",
        "arg_engine": "Motor de persistencia (por defecto: mongo)",
        "arg_password": "Clave vía argumento CLI (inseguro; prefiere --password-stdin o autogeneración)",
        "arg_password_stdin": "Leer clave de forma segura desde entrada estándar (evita exposición en ps)",
        "arg_rotate_password": "Rotar contraseña si el rol <org>_<servicio> ya existe",
        "arg_with_db_admin": "Otorgar rol MongoDB dbAdmin sobre la BD del inquilino (omitido por defecto)",
        "arg_dry_run": "Previsualizar acciones y validar entradas sin aplicar cambios",
        "arg_yes": "Confirmar operaciones destructivas en modo no interactivo",
        "arg_valkey_password": "Contraseña explícita de Valkey (opcional; se genera offline por defecto)",
        "arg_tunnel_subnet": "Subred CIDR para la red de ingreso del inquilino (ej. 172.31.10.0/28)",
        "arg_domain": "Dominio o nombre de host público/interno (ej., 'latex.icg.com', 'docs.local')",
        "arg_target": "Dirección y puerto del servicio interno upstream (por defecto: '<service>:80')",
        "arg_push_target": "Upstream opcional de Nextcloud notify_push (host:puerto) para WebSockets /push",
        "arg_ingress_subnet": "CIDR opcional permitido para HTTP :80 (añade allow/deny all)",
        "arg_no_websocket": "Desactivar cabeceras de actualización WebSocket (activado por defecto)",
        "arg_max_body": "Tamaño máximo del cuerpo de la petición cliente (por defecto: '100M')",
        "arg_org_dir": "Ruta explícita al directorio de la isla de organización (stratum-org)",
        "arg_no_reload": "Guardar archivo de configuración sin probar ni recargar el contenedor Nginx",
        "arg_unique_port": "Puerto de aplicación en stratum_applications (permitidos: 80, 3000, 7867, 8000, 8080)",
        "arg_unique_check": "Verificar que el alias app-<proyecto> exista en stratum_applications",
        "arg_live_probes": "Ejecutar sondas DNS y HTTP 403/400 en vivo sobre contenedores activos",
        "arg_output_dir": "Directorio destino del backup (por defecto: resuelto dinámicamente según el entorno)",
        "arg_config_key": "Nombre del parámetro de configuración (core_path, backup_dir, default_lang)",
        "arg_config_value": "Valor del parámetro de configuración",
        "arg_secret_length": "Longitud del secreto generado (por defecto: 32)",
        "arg_secret_count": "Cantidad de secretos a generar (por defecto: 1)",
        "arg_secret_quiet": "Imprimir solo las cadenas del secreto sin encabezados",
        "arg_secret_offline": "Forzar entropía física local sin red (comportamiento por defecto OpSec)",
        "arg_secret_atmospheric": "Habilitar explícitamente muestreo atmosférico externo Open-Meteo",
        "secret_banner_title": "SECRETOS CRIPTOGRAFICOS STRATUM & COSECHADOR DE ENTROPIA REAL",
        "secret_entropy_header": "[~] Fuentes de Entropia Fisica y Ambiental:",
        "secret_weather_label": "* Caos Atmosferico  :",
        "secret_weather_offline": "[Offline/Omitido] Fallback fisico local activo",
        "secret_network_jitter": "* Transito de Red   : {ms:.1f} ms de jitter en propagacion de paquetes",
        "secret_cpu_jitter": "* Jitter de Hardware: {cycles:,} ciclos CPU (delta {variance:,} ns varianza de reloj)",
        "secret_kernel_pool": "* CSPRNG de Kernel  : CryptGenRandom / /dev/urandom (pool de {bits} bits)",
        "secret_sponge_label": "* Esponja Cripto    : Digest HMAC-SHA512 ({bytes:,} bytes fisicos procesados)",
        "secret_ready_note": "[+] Caracteres seguros para shell (a-z, A-Z, 0-9, -, _). Listo para archivos .env.",

        # Organization Messages
        "org_create_title": "[+] ISLA DE ORGANIZACIÓN STRATUM INICIALIZADA",
        "org_delete_title": "[+] ISLA DE ORGANIZACIÓN STRATUM DESAPROVISIONADA",

        # Provisioning & DB Messages
        "db_cli_password_warn": "[!] Advertencia de seguridad: Pasar contraseñas con -p/--password las expone en la tabla de procesos e historial. Usa --password-stdin o autogeneración.",
        "prov_success_title": "[+] APROVISIONAMIENTO MULTI-INQUILINO STRATUM EXITOSO ({engine})",
        "prov_exists_title": "[=] INQUILINO STRATUM YA APROVISIONADO ({engine} — IDEMPOTENTE)",
        "prov_rotated_title": "[+] CONTRASEÑA DE INQUILINO STRATUM ROTADA ({engine})",
        "prov_dry_run_title": "[DRY-RUN] PREVISUALIZACIÓN DE OPERACIÓN STRATUM ({engine})",
        "prov_org": "  Organización ....... : {org}",
        "prov_service": "  Servicio ........... : {service}",
        "prov_db": "  Base de Datos ...... : {db}",
        "prov_user": "  Rol de Aplicación .. : {user}",
        "prov_password": "  Contraseña ......... : {password}",
        "prov_proxy": "  Proxy de Frontera .. : {host}:{port}",
        "prov_uri_header": "  URI de Conexión:",
        "prov_env_header": "  Copiar y Pegar en el archivo .env del Tenant:",

        # Route Messages
        "route_success_title": "[+] RUTA DE INGRESO STRATUM CONFIGURADA EXITOSAMENTE",

        # Backup Messages
        "bk_success_title": "[+] RESPALDO DE INQUILINO STRATUM COMPLETADO ({engine})",
        "bk_artifact": "  Archivo Generado ... : {file}",
        "bk_size": "  Tamaño del Archivo . : {size} KB",
        "bk_error": "[-] Error en Backup: {err}",

        # Config Messages
        "cfg_title": " CONFIGURACIÓN DE PLATAFORMA Y TOPOLOGÍA DE RUTAS STRATUM",
        "cfg_active_file": "Archivo Config Activo",
        "cfg_target_file": "Archivo Config Destino",
        "cfg_none_auto": "Ninguno (usando auto-descubrimiento y valores del entorno)",
        "cfg_core_path": "Directorio Stratum-Core",
        "cfg_source": "Fuente de Resolución",
        "cfg_core_valid": "Integridad Estructura",
        "cfg_backup_dir": "Dir. Backups por Defecto",
        "cfg_lang": "Idioma Activo",
        "cfg_set_success": "[+] Configuración actualizada: '{key}' = '{value}'\n  Guardado en: {file}",

        # Doctor Diagnostics
        "doc_title": " DIAGNÓSTICO DE PLATAFORMA Y DOCTOR DEL SISTEMA STRATUM",
        "doc_pass": "[PASS]",
        "doc_warn": "[WARN]",
        "doc_fail": "[FAIL]",
        "doc_info": "[INFO]",
        "doc_docker_ok": "Demonio Docker: Activo y accesible.",
        "doc_docker_fail": "Demonio Docker: No está en ejecución o el usuario carece de permisos.",
        "doc_root_ok": "Directorio Stratum Core: Encontrado en '{root}' (fuente: {source}).",
        "doc_root_warn": "Directorio Stratum Core: No encontrado en rutas hermanas ni estándar. Ejecuta 'stratum config set core_path <ruta>' o define STRATUM_CORE_PATH.",
        "doc_cfg_ok": "Perfil de Configuración: Cargado desde '{file}'.",
        "doc_cfg_auto": "Perfil de Configuración: No se encontró archivo. Usando auto-detección cero-configuración.",
        "doc_dmz_ok": "Red Compartida DMZ: 'stratum_dmz' está activa (internal: true).",
        "doc_dmz_warn": "Red Compartida DMZ: 'stratum_dmz' no encontrada.",
        "doc_dmz_fail": "Red Compartida DMZ: Error inspeccionando 'stratum_dmz' o falta internal:true.",
        "doc_overcommit_ok": "Overcommit del Kernel: vm.overcommit_memory está configurado en '1'.",
        "doc_overcommit_warn": "Overcommit del Kernel: vm.overcommit_memory es '{val}' (recomendado: '1' para Valkey/Redis protocolo RESP).",
        "doc_overcommit_skip": "Overcommit del Kernel: El host no es Linux (omitiendo verificación de /proc).",
        "doc_perm_ok": "Permisos de Archivos: Los archivos .env secretos tienen permisos restringidos (0600/0400).",
        "doc_perm_warn": "Permisos: '{file}' tiene permisos {mode} (recomendado: chmod 600).",
        "doc_bk_dir_ok": "Directorio de Backups: '{path}' tiene permisos de escritura.",
        "doc_bk_dir_warn": "Directorio de Backups: '{path}' no existe aún (se creará automáticamente).",
        "doc_bk_dir_fail": "Directorio de Backups: Permiso denegado al escribir en '{path}'.",
        "doc_summary": " Resumen Diagnóstico: {passed} aprobados, {failed} fallidos, {info} info ({total} total).",

        # Status Messages
        "status_title": " STRATUM-CORE - ESTADO DE PLATAFORMA Y SALUD DE CONTENEDORES",
        "status_col_role": "COMPONENTE / ROL",
        "status_col_container": "NOMBRE DEL CONTENEDOR",
        "status_col_health": "ESTADO",
    }
}


def get_system_language() -> str:
    """Determines the active OS system language (defaults to 'en')."""
    try:
        sys_loc = locale.getlocale()[0]
        if sys_loc and sys_loc.lower().startswith("es"):
            return "es"
    except Exception:
        pass
    env_lang = os.environ.get("LC_ALL", "") or os.environ.get("LANG", "")
    if env_lang.lower().startswith("es"):
        return "es"
    return "en"


def get_language() -> str:
    """Returns the active runtime language identifier ('en' or 'es')."""
    global _RUNTIME_OVERRIDE_LANG
    if _RUNTIME_OVERRIDE_LANG in ("es", "en"):
        return _RUNTIME_OVERRIDE_LANG

    env_stratum_lang = os.environ.get("STRATUM_LANG", "").strip().lower()
    if env_stratum_lang in ("es", "en"):
        return env_stratum_lang

    from .config import load_stratum_config
    cfg = load_stratum_config()
    if "default_lang" in cfg and cfg["default_lang"] in ("es", "en"):
        return cfg["default_lang"]

    return get_system_language()


def set_language(lang: Any) -> None:
    """Overrides the active runtime language (explicit runtime override)."""
    global _RUNTIME_OVERRIDE_LANG
    if lang is None:
        _RUNTIME_OVERRIDE_LANG = None
        return
    clean = str(lang).strip().lower()
    if clean in ("es", "en"):
        _RUNTIME_OVERRIDE_LANG = clean
    else:
        _RUNTIME_OVERRIDE_LANG = "en"


def t(key: str, **kwargs: Any) -> str:
    """
    Translates a localization key into the active language with optional parameter formatting.
    """
    lang = get_language()
    catalog = TRANSLATIONS.get(lang, TRANSLATIONS["en"])
    message = catalog.get(key)

    if not message and lang != "en":
        message = TRANSLATIONS["en"].get(key)

    if not message:
        return key

    if kwargs:
        try:
            return message.format(**kwargs)
        except Exception:
            return message
    return message
