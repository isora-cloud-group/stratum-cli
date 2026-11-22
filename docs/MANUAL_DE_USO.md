# Manual de Operaciones y Guía de Uso — Stratum-CLI
### Stratum Sovereign Multi-Tenant Architecture — Isolation-by-Design Tooling Suite

> **«Aislamiento por diseño, no por disciplina»**  
> *(“Isolation by design, not by discipline”)*

**Plataforma:** Stratum-Core Orchestration Engine  
**Versión de CLI:** 3.0.0  
**Arquitecta / Autora:** Sandra Gabriela Puerto Torres (SGPT) · **Distribuidor:** Isora Cloud Group  
**Sitio Web:** [https://sandrapuerto.com](https://sandrapuerto.com) · [https://stratum.isora.com.co](https://stratum.isora.com.co)

---

## 📖 Tabla de Contenidos
1. [Introducción, Principios y Responsabilidad Compartida](#1-introducción-principios-y-responsabilidad-compartida)
2. [Instalación en el Servidor (VPS / Local)](#2-instalación-en-el-servidor-vps--local)
3. [Gestión de Configuración y Topología de Rutas (`stratum config`)](#3-gestión-de-configuración-y-topología-de-rutas-stratum-config)
4. [Flujo 1: Ciclo de Vida de Organizaciones (`stratum org`)](#4-flujo-1-ciclo-de-vida-de-organizaciones-stratum-org)
5. [Flujo 2: Aprovisionar, Rotar y Eliminar Bases de Datos (`stratum db`)](#5-flujo-2-aprovisionar-rotar-y-eliminar-bases-de-datos-stratum-db)
6. [Flujo 3: Rutas de Ingreso y Portero `unique-org` (`stratum route`)](#6-flujo-3-rutas-de-ingreso-y-portero-unique-org-stratum-route)
7. [Flujo 4: Respaldos (Backups) y Restauración (`stratum backup`)](#7-flujo-4-respaldos-backups-y-restauración-stratum-backup)
8. [Flujo 5: Monitoreo, Estado y Auditoría de Aislamiento (`status` & `doctor`)](#8-flujo-5-monitoreo-estado-y-auditoría-de-aislamiento-status--doctor)
9. [Flujo 6: Generación de Secretos Offline por Defecto (`stratum secret`)](#9-flujo-6-generación-de-secretos-offline-por-defecto-stratum-secret)
10. [Tabla Rápida de Comandos (Cheat Sheet)](#10-tabla-rápida-de-comandos-cheat-sheet)

> 📚 **Ver también:** [Arquitectura e Integración con Overleaf CE](OVERLEAF_INTEGRATION.md) · [Avisos de Licencias de Terceros](../THIRD-PARTY-NOTICES.md)

---

## 1. Introducción, Principios y Responsabilidad Compartida

**Stratum** es una arquitectura de referencia y un conjunto de herramientas para operar múltiples organizaciones (inquilinos) o una organización única multi-aplicación (`unique-org`) sobre una misma infraestructura, mediante **namespaces de red del kernel Linux, reglas `DOCKER-USER` y un plano de control en línea de comandos**. Está diseñada para reducir la dependencia de la disciplina operativa y **no constituye garantía de resultado**.

### Principios de Diseño en v3.0.0
- **Slugs Canónicos y Roles por Servicio (`<org>_<servicio>`):** Tanto el identificador de organización como el de servicio/proyecto cumplen `^[a-z][a-z0-9-]{0,31}$` (generando nombres de base de datos y roles dedicados `<org>_<servicio>` con límite `<= 63` caracteres).
- **Cero Secretos en Argumentos CLI (`stdin` + entorno):** Los comandos `psql` y `mongosh --quiet --file /dev/stdin` reciben sus cargas vía `stdin`, evitando exponer contraseñas en `ps` o bloques `DO $$`.
- **«Zero Public Ports (`0.0.0.0` prohibido)»:** Ningún contenedor publica puertos en `0.0.0.0` ni `::`. Las únicas excepciones auditables por `stratum doctor` son `NPM_ADMIN_BIND` (en loopback `127.0.0.0/8`, `::1`, o Tailscale `100.64.0.0/10`, u omitido vía túnel en `unique-org`) y el puerto de pruebas `127.0.0.1` en el perfil `standalone`.
- **Migración a Valkey (`valkey/valkey:8.1-alpine`):** Los cachés soberanos emplean **Valkey** (licencia BSD-3-Clause). Las menciones residuales a **Redis®** tienen carácter estrictamente nominativo para compatibilidad con el protocolo **RESP** o contenedores heredados.

### Descargo de Responsabilidad Compartida
Stratum provee aislamiento entre organizaciones/capas mediante namespaces de red del kernel y endurecimiento base; **el operador asume el riesgo residual de movimiento lateral dentro de redes compartidas de aplicaciones** (`stratum_<org>_internal` en `multi-org` estándar o `stratum_applications` en `unique-org` estándar), recomendándose los perfiles `*-dedicated` para cargas de alto riesgo (p. ej. Overleaf o Nextcloud).

---

## 2. Instalación en el Servidor (VPS / Local)

```bash
# 1. Clonar el repositorio
git clone https://github.com/sandra-puerto/stratum-cli.git /opt/stratum-cli
cd /opt/stratum-cli

# 2. Instalación estándar con sudo
sudo bash install.sh

# Opción sin root (espacio de usuario):
INSTALL_DIR=~/.local/bin bash install.sh

# Opción automatizada CI/CD (no interactiva):
sudo bash install.sh --yes --core-path /srv/infra/stratum-core
```

---

## 3. Gestión de Configuración y Topología de Rutas (`stratum config`)

```bash
stratum config show
stratum config set core_path /srv/infra/stratum-core
stratum config set backup_dir /mnt/volume_backups
stratum config set default_lang es
stratum config get core_path
```

---

## 4. Flujo 1: Ciclo de Vida de Organizaciones (`stratum org`)

### Inicializar una Isla de Organización
Crea el directorio de la organización (copiando archivos base no secretos desde `../stratum-org` si existe plantilla) y genera un `.env` con permisos `0600` (en POSIX), configuración de **Valkey** (`valkey/valkey:8.1-alpine`) y secreto `VALKEY_PASSWORD` generado offline:

```bash
# Previsualizar sin modificar archivos
stratum org create acme --org-dir /opt/acme/stratum-org --tunnel-subnet 172.31.10.0/28 --dry-run

# Crear/inicializar organización (idempotente: no sobrescribe .env existente)
stratum org create acme --org-dir /opt/acme/stratum-org --tunnel-subnet 172.31.10.0/28
```

### Desaprovisionar una Organización (GDPR Art. 17)
Detiene el stack Compose (`docker compose down -v --remove-orphans`), elimina redes (`stratum_<org>_internal`, `stratum_<org>_ingress`) y volúmenes de la organización:

```bash
stratum org delete acme --org-dir /opt/acme/stratum-org --dry-run
stratum org delete acme --org-dir /opt/acme/stratum-org --yes
```

*(En modo no interactivo exige `--yes` y valida las rutas contra path traversal.)*

---

## 5. Flujo 2: Aprovisionar, Rotar y Eliminar Bases de Datos (`stratum db`)

### Crear Base de Datos y Rol Dedicado `<org>_<servicio>`
```bash
# PostgreSQL 16 (verifica password_encryption = scram-sha-256 y ejecuta REVOKE ALL FROM PUBLIC)
stratum db create isora nextcloud --engine postgres

# MongoDB 8.0 (rol mínimo readWrite en <org>_<servicio>)
stratum db create sgpt overleaf --engine mongo

# Añadir dbAdmin explícitamente solo cuando un instalador lo requiera
stratum db create sgpt overleaf --engine mongo --with-db-admin

# Inyectar contraseña vía stdin (recomendado frente a -p/--password)
printf '%s\n' "$MI_CLAVE_SEGURA" | stratum db create isora nextcloud -e postgres --password-stdin

# Previsualizar sin aplicar cambios
stratum db create isora nextcloud -e postgres --dry-run
```

> **Idempotencia garantizada:** Re-ejecutar `stratum db create` cuando el rol `<org>_<servicio>` ya existe **conserva intacta la contraseña actual** a menos que pases `--rotate-password`.

### Rotar Contraseña y Eliminar Base de Datos
```bash
# Rotar contraseña (autogenerada offline o leída desde stdin)
stratum db rotate-password isora nextcloud -e postgres
printf '%s\n' "$NUEVA_CLAVE" | stratum db rotate-password isora nextcloud -e postgres --password-stdin

# Eliminar base de datos y rol de un servicio
stratum db drop isora nextcloud -e postgres --dry-run
stratum db drop isora nextcloud -e postgres --yes

# Listar motores disponibles
stratum db list-engines
```

---

## 6. Flujo 3: Rutas de Ingreso y Portero `unique-org` (`stratum route`)

### Escenarios Multi-Org (`stratum-org`)
Genera `nginx/conf.d/<servicio>.conf` y valida sintaxis atómicamente (`nginx -t` + rollback automático + `nginx -s reload`):

```bash
# Ruta estándar + subruta WebSocket /push para Nextcloud notify_push
stratum route add isora nextcloud --domain cloud.isora.com --target nextcloud:80 \
  --push-target nextcloud-push:7867 --max-body 250M

# Restringir HTTP :80 estrictamente a la subred de ingreso del túnel
stratum route add isora overleaf --domain latex.isora.com --target overleaf:80 \
  --ingress-subnet 172.31.10.0/28

stratum route list isora
stratum route reload isora
stratum route remove isora overleaf
```

### Escenario Mono-Org (`unique-org` con `stratum-apps-gatekeeper`)
Valida el alias `app-<proyecto>` (`^app-[a-z0-9][a-z0-9-]{0,48}$`) y puerto en la lista blanca `{80, 3000, 7867, 8000, 8080}`, verifica opcionalmente el alias en `stratum_applications` (`--check`), e imprime el bloque exacto para *Custom Nginx Configuration* en NPM:

```bash
stratum route unique-org nextcloud --port 80 --domain cloud.acme.com
stratum route unique-org nextcloud-push --port 7867 --check
```

---

## 7. Flujo 4: Respaldos (Backups) y Restauración (`stratum backup`)

Los respaldos se almacenan comprimidos y con permisos `0600` (en POSIX) dentro de `<backup_dir>/<org>/`:

```bash
stratum backup sgpt overleaf --engine mongo
stratum backup isora nextcloud --engine postgres -o /mnt/backups
```

### Restauración Manual en Emergencias
```bash
# MongoDB
docker exec -i stratum-database-mongodb mongorestore \
  -u stratum_admin --authenticationDatabase admin \
  --nsInclude="sgpt_overleaf.*" --gzip --archive < /ruta/sgpt_overleaf_YYYYMMDD_HHMMSS.archive.gz

# PostgreSQL
docker exec -i stratum-database-postgres pg_restore \
  -U stratum_admin -d isora_nextcloud --clean < /ruta/isora_nextcloud_YYYYMMDD_HHMMSS.pgdump
```

---

## 8. Flujo 5: Monitoreo, Estado y Auditoría de Aislamiento (`status` & `doctor`)

### Diagnóstico Integral (`stratum doctor`)
Emite verificaciones claras `[PASS]` / `[FAIL]` / `[INFO]` y retorna código de salida `1` si cualquier control falla:
- Demonio Docker, raíz `stratum-core`, archivo de configuración y permisos `0600` en `.env`.
- `internal: true` en `stratum_dmz`, `stratum_database_internal`, `stratum_gateway_internal`, `stratum_applications`, `stratum_*_internal` y `stratum_*_ingress`.
- `stratum_egress` (`enable_icc=false`, solo `cloudflared`, cardinalidad `1` en `unique-org`), `stratum_gateway_internal` (`<= 2` o exacto `2` en `unique-org`), `stratum_outbound` (`0` motores y `0` `cloudflared`).
- **Zero Public Ports:** falla ante cualquier puerto en `0.0.0.0`, `::` o fuera de loopback/`100.64.0.0/10` (`NPM_ADMIN_BIND`), restringiendo apps exclusivamente a `127.0.0.1` en `standalone`.
- Confinamiento de motores (`postgres`, `mongodb`, `valkey`, `redis`) fuera de `stratum_dmz` y `stratum_applications`.
- Combinaciones incompatibles de `COMPOSE_PROFILES` y contenedores simultáneos (`multi-org` + `unique-org`, `unique-org` + `unique-org-dedicated`, `standalone` + producción, `all`).
- Reglas `DOCKER-USER` vía `scripts/stratum-firewall.sh verify` (en hosts Linux root con `iptables`; `[INFO]` en Windows/no-root).
- Sondas en vivo opcionales (`--live-probes`): resolución DNS de `cloudflared` y barrera `403`/`400` en `stratum-apps-gatekeeper`.

```bash
stratum doctor
stratum doctor --live-probes
stratum status
```

---

## 9. Flujo 6: Generación de Secretos Offline por Defecto (`stratum secret`)

Por seguridad operativa (OpSec), `stratum secret` opera **offline por defecto** combinando el CSPRNG del kernel OS, jitter de CPU y esponja HMAC-SHA512 con muestreo por rechazo sin sesgo modular:

```bash
stratum secret -l 32
stratum secret -l 24 -n 3
stratum secret -q

# Solo si deseas incluir muestreo atmosférico externo de coordenadas esféricas continuas:
stratum secret --atmospheric
```

---

## 10. Tabla Rápida de Comandos (Cheat Sheet)

| Tarea / Operación | Comando CLI |
|---|---|
| **Crear/inicializar isla de organización (Valkey)** | `stratum org create <org> [--org-dir DIR] [--tunnel-subnet CIDR] [--dry-run]` |
| **Desaprovisionar isla de organización** | `stratum org delete <org> [--org-dir DIR] [--dry-run] [--yes]` |
| **Crear BD y rol dedicado `<org>_<servicio>`** | `stratum db create <org> <servicio> -e [mongo\|postgres] [--rotate-password] [--password-stdin]` |
| **Rotar contraseña de rol de BD** | `stratum db rotate-password <org> <servicio> -e [mongo\|postgres] [--password-stdin]` |
| **Eliminar BD y rol de servicio** | `stratum db drop <org> <servicio> -e [mongo\|postgres] [--dry-run] [--yes]` |
| **Listar motores de BD registrados** | `stratum db list-engines` |
| **Aprovisionar ruta `stratum-org` (+ `/push`)** | `stratum route add <org> <servicio> --domain <dom> [--push-target host:7867]` |
| **Validar y emitir headers NPM `unique-org`** | `stratum route unique-org <proyecto> [--port 80] [--domain dom] [--check]` |
| **Listar / recargar / eliminar rutas** | `stratum route [list\|reload\|remove] <org> [servicio]` |
| **Crear backup aislado (modo `0600`)** | `stratum backup <org> <servicio> -e [mongo\|postgres] [-o DIR]` |
| **Generar secretos criptográficos (offline)** | `stratum secret [-l 32] [-n 1] [-q] [--atmospheric]` |
| **Ver estado dinámico de contenedores** | `stratum status` |
| **Auditar aislamiento y puertos** | `stratum doctor [--live-probes]` |
| **Gestionar configuración persistente** | `stratum config [show\|set <k> <v>\|get <k>]` |

---

> **Mantenimiento y Soporte:** **contact@isora.com.co** · **Seguridad:** **security@isora.com.co** · **Licencia:** Apache-2.0
