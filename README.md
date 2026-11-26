<div align="center">

# 🏢 ISORA CLOUD GROUP
## Stratum-CLI
### Command-Line Orchestrator for Stratum Sovereign Multi-Tenant Architecture

[![Umbrella Organization](https://img.shields.io/badge/Umbrella%20Org-Isora%20Cloud%20Group-0ea5e9?style=for-the-badge&logo=cloud&logoColor=white)](https://isora.com.co)
[![Architect & Designer](https://img.shields.io/badge/Architect%20%26%20Designer-Sandra%20Gabriela%20Puerto%20Torres%20(SGPT)-f59e0b?style=for-the-badge&logo=shield&logoColor=white)](https://www.linkedin.com/in/sandra-puerto/)
[![GitHub](https://img.shields.io/badge/GitHub-@sandra--puerto-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/sandra-puerto)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Sandra%20Gabriela%20Puerto%20Torres%20(SGPT)-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/sandra-puerto/)
[![Code Implementation](https://img.shields.io/badge/Powered%20By-Google%20Antigravity%20AI-6366f1?style=for-the-badge&logo=google&logoColor=white)](#)
[![Initial Synthesis](https://img.shields.io/badge/v1%20Synthesis-DeepSeek-0ea5e9?style=for-the-badge&logo=deepseek&logoColor=white)](#)
[![CLI Version](https://img.shields.io/badge/CLI-v3.1.0-6366f1?style=for-the-badge&logo=gnubash&logoColor=white)](#3-prerequisites)
[![Platform](https://img.shields.io/badge/Platform-Stratum%20Core%20v3.1-4f46e5?style=for-the-badge&logo=docker&logoColor=white)](https://github.com/isora-cloud-group/stratum-core)
[![License](https://img.shields.io/badge/License-Apache--2.0-10b981?style=for-the-badge)](LICENSE)

*«Aislamiento por diseño, no por disciplina»*

---
</div>

> **«Aislamiento por diseño, no por disciplina»** — *(“Isolation by design, not by discipline”)*  
>  
> Plano de control administrativo y orquestador del conjunto **Stratum Sovereign Multi-Tenant Architecture**.  
> *Stratum es una arquitectura de referencia y un conjunto de herramientas para operar una o múltiples organizaciones mediante la unidad universal `stratum-org`, namespaces de red del kernel Linux, reglas `DOCKER-USER` y CLI soberano. No constituye garantía de resultado.*  
>  
> 📖 **[Guía de Uso & Manual de Operaciones en Español](docs/MANUAL_DE_USO.md)** · ⚖️ **[Third-Party Notices & Upstream Container Licenses](THIRD-PARTY-NOTICES.md)**

---

## 1. Overview

`stratum-cli` is the zero-dependency command-line orchestrator for **[Stratum-Core](https://github.com/sandra-puerto/stratum-core)** and universal **[Stratum-Org](https://github.com/sandra-puerto/stratum-org)** organizational islands, supporting all three Tier 3 deployment profiles (`delegated`, `isolated`, and `test`, plus optional `outbound`/`worker`).

```text
   stratum db create <org> <service> -e [mongo|postgres|valkey]
                             │
       ┌─────────────────────┼─────────────────────┐
       ▼                     ▼                     ▼
  MongoDB 8.0          PostgreSQL 16         Valkey 8.1 ACL
 <org>_<svc> (DB)     <org>_<svc> (DB)      <org>_<svc> (user)
 readWrite role       REVOKE CREATE/PUBLIC  ~<org>_<svc>:* &*
 stdin JS + env       stdin SQL + scram     ACL LOAD live reload
```

---

## 2. Key Features

- 🔒 **Per-Service Persistence & Valkey ACLs (`stratum db`):** Enforces canonical slugs (`^[a-z][a-z0-9-]{0,31}$`) mapped to `<org>_<service>` roles/accounts (`<= 63` chars) across **PostgreSQL 16** (`scram-sha-256` + `REVOKE CREATE ON SCHEMA public FROM PUBLIC`), **MongoDB 8.0** (`readWrite`), and **Valkey 8.1** (`/data/users.acl` prefix ACLs `~<org>_<svc>:* &<org>_<svc>:*` + zero-downtime `ACL LOAD` via `stratum_acl`).
- 🏢 **Universal Org Lifecycle & Central NPM Bay Sync (`stratum org`):** Scaffolds both `stratum-org/.env` and `stratum-org/tunnel/.env` (`0600`), connects Central NPM (`stratum-gateway-npm`) to each bay `stratum_<org>_ingress` (`stratum.role=bay`), and atomically updates `stratum-core/gateway/docker-compose.bays.yml` (`org create` / `org delete`).
- 🌐 **Strict Router Vhosts (`stratum route`):** Writes Nginx vhosts using `include /tmp/stratum_http_listen.conf;` (`${ROUTER_DMZ_IP}:80`), with Nextcloud `/push` WebSockets and atomic `nginx -t` + rollback + `nginx -s reload`.
- 📊 **Subnet Occupancy & Label Status (`stratum status`):** Discovers tiers via `stratum.org`, `stratum.role`, and `stratum.mode` Docker labels and reports active subnet CIDRs + `/28` IP occupancy (`%`).
- 🩺 **Zero Public Ports, Bay Reconcile & Host Auditor (`stratum doctor`):** Audits `/etc/docker/daemon.json` (`10.200.0.0/16` `/28` + `live-restore`), host kernel route collisions (`10.200.0.0/16`, `10.201.0.0/16`), `/28` >80% occupancy alerts, bay 2-member integrity (`--reconcile`), `internal: true`, `enable_icc=false`, `NPM_ADMIN_BIND` (loopback or Tailscale `100.64.0.0/10`), `--profile test` loopback binds, workload profile exclusivity (`delegated` vs `isolated` vs `test`), `stratum-firewall.sh verify`, and `--live-probes`.
- 🔑 **Offline-First Entropy Harvester (`stratum secret`):** Generates shell-safe secrets locally using OS CSPRNG + CPU jitter + HMAC-SHA512.
- ⚡ **Zero External Runtime Dependencies:** Pure Python 3.10+ standard library.

---

## 3. Prerequisites

| Item | Requirement | Notes |
|---|---|---|
| **Python** | 3.10 or later (3.10 – 3.13 tested) | Standard library only (`dependencies = []`) |
| **Docker Engine** | 24.0 or later | Configure `/etc/docker/daemon.json` with `10.200.0.0/16` `/28` pool |
| **Docker Compose** | v2.20 or later | Compose plugin (`docker compose`) |
| **Platform** | `stratum-core` v3.1+ & `stratum-org` v3.1+ | Linux host required for `DOCKER-USER`, `daemon.json`, and `0600` checks |

---

## 4. Installation

```bash
git clone https://github.com/sandra-puerto/stratum-cli.git /opt/stratum-cli
cd /opt/stratum-cli
sudo bash install.sh --yes --core-path /srv/infra/stratum-core
stratum config show
stratum doctor
```

---

## 5. Command Reference

### 5.1 Organization Island Lifecycle & Bays (`stratum org`)
```bash
stratum org create acme --org-dir /opt/acme/stratum-org
stratum org create acme --dry-run
stratum org delete acme --org-dir /opt/acme/stratum-org --yes
```

### 5.2 Database & Valkey ACL Provisioning (`stratum db`)
```bash
stratum db create isora nextcloud --engine postgres
stratum db create sgpt overleaf --engine mongo [--with-db-admin]
stratum db create isora laravel --engine valkey

printf '%s\n' "$SECRET" | stratum db create isora laravel -e valkey --password-stdin
stratum db rotate-password isora laravel -e valkey
stratum db drop isora laravel -e valkey --yes
stratum db list-engines
```

### 5.3 Router Vhosts (`stratum route`)
```bash
stratum route add isora nextcloud --domain cloud.isora.com --target nextcloud:80 \
  --push-target nextcloud-push:7867 --max-body 250M
stratum route list isora
stratum route reload isora
stratum route remove isora overleaf
```

### 5.4 Backups, Status, Diagnostics & Secrets
```bash
stratum backup sgpt overleaf --engine mongo
stratum backup isora nextcloud --engine postgres -o /mnt/backups

stratum status
stratum doctor
stratum doctor --reconcile --live-probes
stratum secret -l 32 -n 1 -q
```

---

## 6. Security Policy: Zero Public Ports & Shared Responsibility

- **Zero Public Ports (`0.0.0.0` / `::` Prohibited):** Only `NPM_ADMIN_BIND` (loopback or Tailscale CGNAT `100.64.0.0/10`) and `--profile test` (`127.0.0.1` loopback default) bind host interfaces (`ADR-0007`).
- **Residual Risks & Shared Responsibility:** Central NPM terminates L7 ingress across connected org bays (`gateway/`), and workloads under `--profile delegated` share `stratum_<org>_internal`. Deploy untrusted or high-risk applications (Nextcloud, Overleaf, etc.) under **`--profile isolated`** (`<app>_internal`).

---

## 7. Architecture, Design & Ownership

* **Architecture & Systems Design:** Sandra Gabriela Puerto Torres (SGPT) *(architect and designer; not the code creator)*
* **Umbrella Organization:** Isora Cloud Group *(non-commercial project organization; released freely to the community)*
* **Profiles & Social:** [GitHub: @sandra-puerto](https://github.com/sandra-puerto) · [LinkedIn: Sandra Gabriela Puerto Torres](https://www.linkedin.com/in/sandra-puerto/) · [sandrapuerto.com](https://sandrapuerto.com)
* **Code Generation & AI Engineering:** Google Antigravity AI · DeepSeek *(initial v1 code generation)*
* **Contacts:** [contact@isora.com.co](mailto:contact@isora.com.co) · [security@isora.com.co](mailto:security@isora.com.co) · [legal@isora.com.co](mailto:legal@isora.com.co)

---

## 8. License & Disclaimers

Distributed under the **Apache License, Version 2.0 (Apache-2.0)**. See [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Provided `"AS IS"` without warranties; Stratum carries no compliance certification (ISO/SOC 2/GDPR). Trademarks (**Docker®**, **PostgreSQL®**, **MongoDB®**, **Nginx®**, **Valkey™**, **Redis®** nominative RESP reference, **Python®**, **Tailscale®**, **Cloudflare®**) belong to their respective owners.
