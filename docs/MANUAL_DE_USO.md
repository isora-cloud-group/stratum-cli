# Manual de Operaciones y Guía de Uso — Stratum-CLI
### Stratum Sovereign Multi-Tenant Architecture — Isolation-by-Design Tooling Suite

> **«Aislamiento por diseño, no por disciplina»**  
> *(“Isolation by design, not by discipline”)*

**Plataforma:** Stratum Orchestration Engine  
**Versión de CLI:** 3.1.0  
**Arquitecta y Diseñadora:** Sandra Gabriela Puerto Torres (SGPT) *(no creadora del código; código generado por Google Antigravity AI y DeepSeek v1)* · **Distribuidor:** Isora Cloud Group  
**Sitio Web:** [https://sandrapuerto.com](https://sandrapuerto.com) · [https://stratum.isora.com.co](https://stratum.isora.com.co)

---

## 📖 Tabla de Contenidos
1. [Introducción y Modelo Universal (`stratum-org` + Bahías)](#1-introducción-y-modelo-universal-stratum-org--bahías)
2. [Instalación en el Servidor Linux](#2-instalación-en-el-servidor-linux)
3. [Gestión de Configuración (`stratum config`)](#3-gestión-de-configuración-stratum-config)
4. [Flujo 1: Organizaciones y Bahías (`stratum org`)](#4-flujo-1-organizaciones-y-bahías-stratum-org)
5. [Flujo 2: Persistencia Postgres/Mongo y ACLs de Valkey (`stratum db`)](#5-flujo-2-persistencia-postgresmongo-y-acls-de-valkey-stratum-db)
6. [Flujo 3: Rutas L7 del Router Organizacional (`stratum route`)](#6-flujo-3-rutas-l7-del-router-organizacional-stratum-route)
7. [Flujo 4: Respaldos (`stratum backup`)](#7-flujo-4-respaldos-stratum-backup)
8. [Flujo 5: Estado, Ocupación `/28` y Doctor (`status` & `doctor`)](#8-flujo-5-estado-ocupación-28-y-doctor-status--doctor)
9. [Tabla Rápida de Comandos](#9-tabla-rápida-de-comandos)

> 📚 **Ver también:** [Avisos de Licencias de Terceros](../THIRD-PARTY-NOTICES.md)

---

## 1. Introducción y Modelo Universal (`stratum-org` + Bahías)

Desde **v3.1.0**, `stratum-cli` orquesta despliegues tanto mono-organización como multi-organización mediante la unidad universal `stratum-org`:
- **Sin `0.0.0.0` (Zero Public Ports):** únicamente el panel admin `:81` de Central NPM (`127.0.0.1` o Tailscale `100.64.0.0/10`) y el modo `--profile test` (`127.0.0.1`) enlazan puertos locales.
- **Tres modos exclusivos de carga de trabajo:** `delegated`, `isolated` y `test` (+ opcionales `outbound` / `worker`).
- **Redes determinísticas:** núcleo fijo `10.201.0.0/16` + pool `/28` automático en `10.200.0.0/16` (`/etc/docker/daemon.json`).

---

## 2. Instalación en el Servidor Linux

```bash
git clone https://github.com/sandra-puerto/stratum-cli.git /opt/stratum-cli
cd /opt/stratum-cli
sudo bash install.sh --yes --core-path /srv/infra/stratum-core
```

---

## 3. Gestión de Configuración (`stratum config`)

```bash
stratum config show
stratum config set core_path /srv/infra/stratum-core
stratum config set backup_dir /mnt/volume_backups
stratum config set default_lang es
```

---

## 4. Flujo 1: Organizaciones y Bahías (`stratum org`)

`stratum org create` crea tanto `.env` de `stratum-org` como `tunnel/.env` (ambos modo `0600`), conecta la bahía `stratum_<org>_ingress` al NPM central y regenera `stratum-core/gateway/docker-compose.bays.yml`:

```bash
stratum org create acme --org-dir /opt/acme/stratum-org
stratum org create acme --dry-run
stratum org delete acme --org-dir /opt/acme/stratum-org --yes
```

---

## 5. Flujo 2: Persistencia Postgres/Mongo y ACLs de Valkey (`stratum db`)

```bash
# PostgreSQL 16 (scram-sha-256 + REVOKE CREATE ON SCHEMA public FROM PUBLIC)
stratum db create isora portal --engine postgres

# MongoDB 8.0 (rol mínimo readWrite)
stratum db create sgpt api --engine mongo

# Valkey 8.1 (usuario ACL <org>_<app> limitado a ~<org>_<app>:* + recarga ACL LOAD en vivo)
stratum db create isora portal --engine valkey

# Rotar o eliminar en cualquier motor (postgres | mongo | valkey)
stratum db rotate-password isora portal -e valkey
stratum db drop isora portal -e valkey --yes
```

---

## 6. Flujo 3: Rutas L7 del Router Organizacional (`stratum route`)

Cada archivo en `nginx/conf.d/*.conf` incluye `/tmp/stratum_http_listen.conf` (`listen ${ROUTER_DMZ_IP}:80;`), impidiendo que el enrutador escuche HTTP sobre `org_internal`:

```bash
stratum route add isora nextcloud --domain cloud.isora.com --target nextcloud:80 \
  --push-target nextcloud-push:7867 --max-body 250M
stratum route list isora
stratum route reload isora
stratum route remove isora nextcloud
```

---

## 7. Flujo 4: Respaldos (`stratum backup`)

```bash
stratum backup sgpt api --engine mongo
stratum backup isora portal --engine postgres -o /mnt/backups
```

---

## 8. Flujo 5: Estado, Ocupación `/28` y Doctor (`status` & `doctor`)

```bash
# Contenedores descubiertos por labels stratum.* + tabla de subredes y % ocupación /28
stratum status

# Auditoría integral (daemon.json /28, colisión de rutas, bahías, puertos, perfiles, firewall)
stratum doctor

# Reconectar bahías faltantes en Central NPM y regenerar docker-compose.bays.yml
stratum doctor --reconcile --live-probes
```

---

## 9. Tabla Rápida de Comandos

| Operación | Comando |
|---|---|
| Crear isla y bahía | `stratum org create <org> [--org-dir DIR]` |
| Eliminar isla y bahía | `stratum org delete <org> [--yes]` |
| Crear BD / ACL Valkey | `stratum db create <org> <svc> -e [postgres\|mongo\|valkey]` |
| Rotar / eliminar BD o ACL | `stratum db [rotate-password\|drop] <org> <svc> -e [postgres\|mongo\|valkey]` |
| Añadir ruta Nginx | `stratum route add <org> <svc> --domain <dom> [--target host:port]` |
| Respaldos aislados | `stratum backup <org> <svc> -e [postgres\|mongo]` |
| Salud + ocupación `/28` | `stratum status` |
| Auditoría y reconciliación | `stratum doctor [--reconcile] [--live-probes]` |
| Generar secretos offline | `stratum secret [-l 32] [-n 1] [-q]` |
