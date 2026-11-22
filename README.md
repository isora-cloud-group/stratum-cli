<div align="center">

# 🏢 ISORA CLOUD GROUP
## Stratum-CLI
### Command-Line Orchestrator for Stratum Sovereign Multi-Tenant Architecture

[![Commercial Brand & Distributor](https://img.shields.io/badge/Distributor-Isora%20Cloud%20Group-0ea5e9?style=for-the-badge&logo=cloud&logoColor=white)](https://isora.com.co)
[![Copyright & Architecture](https://img.shields.io/badge/Copyright%20%26%20Architect-Sandra%20Gabriela%20Puerto%20Torres%20(SGPT)-f59e0b?style=for-the-badge&logo=shield&logoColor=white)](https://www.linkedin.com/in/sandra-puerto/)
[![GitHub](https://img.shields.io/badge/GitHub-@sandra--puerto-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/sandra-puerto)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Sandra%20Gabriela%20Puerto%20Torres%20(SGPT)-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/sandra-puerto/)
[![Code Implementation](https://img.shields.io/badge/Powered%20By-Google%20Antigravity%20AI-6366f1?style=for-the-badge&logo=google&logoColor=white)](#)
[![Initial Synthesis](https://img.shields.io/badge/v1%20Synthesis-DeepSeek-0ea5e9?style=for-the-badge&logo=deepseek&logoColor=white)](#)
[![CLI Version](https://img.shields.io/badge/CLI-v3.0.0-6366f1?style=for-the-badge&logo=gnubash&logoColor=white)](#3-prerequisites)
[![Platform](https://img.shields.io/badge/Platform-Stratum%20Core%20v3.0-4f46e5?style=for-the-badge&logo=docker&logoColor=white)](https://github.com/sandra-puerto/stratum-core)
[![License](https://img.shields.io/badge/License-Apache--2.0-10b981?style=for-the-badge)](LICENSE)

*«Aislamiento por diseño, no por disciplina»*

---
</div>

> **«Aislamiento por diseño, no por disciplina»** — *(“Isolation by design, not by discipline”)*  
>  
> Plano de control administrativo y orquestador del conjunto **Stratum Sovereign Multi-Tenant Architecture**.  
> *Stratum es una arquitectura de referencia y un conjunto de herramientas para operar múltiples organizaciones (inquilinos) o una organización única multi-aplicación (`unique-org`) sobre una misma infraestructura, con aislamiento mediante namespaces de red del kernel Linux, reglas `DOCKER-USER` y un plano de control administrativo en línea de comandos. Está diseñada para reducir la dependencia de la disciplina operativa y no constituye garantía de resultado.*  
>  
> 📖 **[Guía de Uso & Manual de Operaciones en Español](docs/MANUAL_DE_USO.md)**  
> 📚 **[Overleaf Community Edition Integration & Architecture](docs/OVERLEAF_INTEGRATION.md)**  
> ⚖️ **[Third-Party Notices & Upstream Container Licenses](THIRD-PARTY-NOTICES.md)**

---

## 1. Overview

`stratum-cli` is the zero-dependency command-line orchestrator designed to automate and audit infrastructure running on **[Stratum-Core](https://github.com/sandra-puerto/stratum-core)** and **[Stratum-Org](https://github.com/sandra-puerto/stratum-org)** across Stratum's five deployment scenarios (`multi-org`, `multi-org-dedicated`, `unique-org`, `unique-org-dedicated`, and `standalone`).

```text
   stratum db create <org> <service> -e [mongo|postgres]
                             │
             ┌───────────────┴───────────────┐
             ▼                               ▼
     MongoDB 8.0 Engine             PostgreSQL 16 Engine
  <org>_<service> (DB)            <org>_<service> (DB)
  <org>_<service> (readWrite)     <org>_<service> (Owner Role, scram-sha-256)
  stdin JS + env auth             stdin SQL + REVOKE ALL FROM PUBLIC
  Idempotent (no silent rotate)   Idempotent (no silent rotate)
             │                               │
             └───────────────┬───────────────┘
                             ▼
             Output Ready-to-Copy Tenant .env
```

---

## 2. Key Features

- 🔒 **Per-Service Database Isolation:** Enforces canonical slugs (`^[a-z][a-z0-9-]{0,31}$`) mapped to dedicated `<org>_<service>` roles and databases (`<= 63` chars), preventing intra-organization lateral credential reuse.
- 🛡️ **Zero CLI-Arg Secrets & Idempotency:** Streams SQL (`psql -v ON_ERROR_STOP=1`) and JS (`mongosh --quiet --file /dev/stdin`) via `stdin` while passing credentials strictly via child environment (`-e VAR`), verifying `scram-sha-256`, revoking `PUBLIC` privileges, and never rotating existing passwords unless `--rotate-password` or `stratum db rotate-password` is invoked.
- 🏢 **Organization Island Lifecycle (`stratum org`):** Scaffolds `stratum-org` islands with `0600` `.env` files configured for **Valkey** (`valkey/valkey:8.1-alpine`, BSD-3-Clause) and atomically tears down Compose stacks, networks, and volumes (`stratum org delete`).
- 🌐 **Multi-Org Ingress & `unique-org` Gatekeeper (`stratum route`):** Manages declarative Nginx routes with atomic `nginx -t` + rollback + reload, Nextcloud `notify_push` (`/push`) WebSockets (`--push-target`), and validates `unique-org` NPM custom headers (`stratum route unique-org`).
- 🩺 **Zero Public Ports Isolation Auditor (`stratum doctor`):** Runs binary `[PASS]` / `[FAIL]` / `[INFO]` audits returning exit code `1` on failures (`internal: true`, `stratum_egress` / `stratum_gateway_internal` / `stratum_outbound`, `NPM_ADMIN_BIND` in loopback or Tailscale `100.64.0.0/10`, `standalone`-only `127.0.0.1` binds, engine confinement, incompatible profiles, `stratum-firewall.sh verify`, and `--live-probes`).
- 🔑 **Offline-First Entropy Harvester (`stratum secret`):** Generates shell-safe secrets (`a-z`, `A-Z`, `0-9`, `-`, `_`) locally by default using OS CSPRNG + CPU timing jitter + HMAC-SHA512 with unbiased rejection sampling (`--atmospheric` opts in to global coordinate weather sampling).
- ⚡ **Zero External Runtime Dependencies:** Built strictly on the Python 3.10+ standard library.

---

## 3. Prerequisites

| Item | Requirement | Notes |
|---|---|---|
| **Python** | 3.10 or later (3.10 – 3.13 tested) | Standard library only (`dependencies = []`) |
| **Docker Engine** | 24.0 or later | Required for `exec`, `doctor`, `status`, `backup`, `org delete` |
| **Docker Compose** | v2.20 or later | Required for Compose profile orchestration |
| **Platform** | `stratum-core` v3.0+ (and `stratum-org` for `multi-org`) | Linux host recommended for `DOCKER-USER` firewall & `0600` POSIX checks |

---

## 4. Installation

```bash
# Clone the repository
git clone https://github.com/sandra-puerto/stratum-cli.git /opt/stratum-cli
cd /opt/stratum-cli

# Interactive install
sudo bash install.sh

# Non-root / user-space install
INSTALL_DIR=~/.local/bin bash install.sh

# Non-interactive CI/CD install
sudo bash install.sh --yes --core-path /srv/infra/stratum-core
```

Verify installation:
```bash
stratum config show
stratum doctor
```

---

## 5. Command Reference

### 5.1 Organization Island Lifecycle (`stratum org`)

```bash
# Initialize an organization island (copies non-secret template from ../stratum-org if present,
# writes 0600 .env with Valkey 8.1 defaults and offline-generated VALKEY_PASSWORD)
stratum org create acme --tunnel-subnet 172.31.10.0/28

# Preview creation without modifying disk
stratum org create acme --org-dir /opt/acme/stratum-org --dry-run

# Atomic deprovisioning (Compose down -v, removes org networks & volumes; requires --yes non-interactively)
stratum org delete acme --org-dir /opt/acme/stratum-org --dry-run
stratum org delete acme --org-dir /opt/acme/stratum-org --yes
```

### 5.2 Database Provisioning, Rotation & Drop (`stratum db`)

```bash
# Provision PostgreSQL database & dedicated role <org>_<service> (scram-sha-256 + REVOKE FROM PUBLIC)
stratum db create isora nextcloud --engine postgres

# Provision MongoDB database & least-privilege readWrite user <org>_<service>
stratum db create sgpt overleaf --engine mongo

# Grant dbAdmin explicitly if an installer requires schema/index admin commands
stratum db create sgpt overleaf --engine mongo --with-db-admin

# Re-running db create is idempotent (preserves existing password unless --rotate-password is set)
stratum db create isora nextcloud --engine postgres --rotate-password

# Supply a custom password safely via stdin (avoids CLI argv / ps exposure)
printf '%s\n' "$CUSTOM_DB_PASS" | stratum db create isora nextcloud -e postgres --password-stdin

# Rotate an existing tenant password
stratum db rotate-password isora nextcloud -e postgres
printf '%s\n' "$NEW_PASS" | stratum db rotate-password isora nextcloud -e postgres --password-stdin

# Drop a tenant database and role (supports --dry-run and --yes)
stratum db drop isora nextcloud -e postgres --dry-run
stratum db drop isora nextcloud -e postgres --yes

# List registered engine drivers
stratum db list-engines
```

**Example Output (MongoDB):**
```text
================================================================================
[+] STRATUM MULTI-TENANT PROVISIONING SUCCESSFUL (MongoDB)
================================================================================
  Organization ....... : SGPT
  Service ............ : overleaf
  Tenant Database .... : sgpt_overleaf
  Application Role ... : sgpt_overleaf
  Password ........... : example_generated_password_24ch
  Boundary Proxy ..... : stratum-database-nginx:27017
--------------------------------------------------------------------------------
  Connection URI:
  mongodb://sgpt_overleaf:example_generated_password_24ch@stratum-database-nginx:27017/sgpt_overleaf?authSource=sgpt_overleaf
================================================================================
```

### 5.3 Ingress Routing & `unique-org` Gatekeeper (`stratum route`)

```bash
# Add a sovereign stratum-org route with atomic nginx -t + rollback + reload
stratum route add isora nextcloud --domain cloud.isora.com --target nextcloud:80 \
  --push-target nextcloud-push:7867 --max-body 250M

# Optionally restrict HTTP :80 access strictly to the tenant ingress CIDR
stratum route add isora overleaf --domain latex.isora.com --target overleaf:80 \
  --ingress-subnet 172.31.10.0/28

# List, reload, or remove routes
stratum route list isora
stratum route reload isora
stratum route remove isora overleaf

# Validate and generate Nginx Proxy Manager (NPM) headers for unique-org apps
# Validates ^app-[a-z0-9][a-z0-9-]{0,48}$ and allowlisted ports {80, 3000, 7867, 8000, 8080}
stratum route unique-org nextcloud --port 80 --domain cloud.acme.com
stratum route unique-org nextcloud --port 7867 --check
```

### 5.4 Isolated Backups (`stratum backup`)

```bash
# Dump isolated tenant database (output written with 0600 permissions on POSIX)
stratum backup sgpt overleaf --engine mongo
stratum backup isora nextcloud --engine postgres -o /mnt/backups
```

### 5.5 Configuration, Status & Diagnostics (`config`, `status`, `doctor`)

```bash
# Configuration topology
stratum config show
stratum config set core_path /srv/apps/stratum-core
stratum config set backup_dir /mnt/backups
stratum config set default_lang es
stratum config get core_path

# Real-time container health (discovers Valkey caches, unique-org gateway, org islands, tunnels)
stratum status

# Comprehensive PASS/FAIL isolation & Zero Public Ports audit (exits 1 on any [FAIL])
stratum doctor
stratum doctor --live-probes
```

### 5.6 Cryptographic Secret Generation (`stratum secret`)

```bash
# Offline by default (OpSec): OS CSPRNG + CPU jitter + HMAC-SHA512
stratum secret
stratum secret -l 24 -n 3
stratum secret -q

# Optional opt-in to dynamic planetary atmospheric chaos sampling
stratum secret --atmospheric
```

---

## 6. Security Policy: Zero Public Ports & Shared Responsibility

- **Zero Public Ports (`0.0.0.0` Prohibited):** No Stratum container may bind `0.0.0.0`, `::`, or public interfaces. `stratum doctor` enforces the only two auditable local exceptions (ADR-0007):
  1. `NPM_ADMIN_BIND` (`stratum-gateway-npm`) strictly within loopback (`127.0.0.0/8`, `::1`) or Tailscale CGNAT (`100.64.0.0/10`), or omitted completely behind Cloudflare Access/WARP (`docker-compose.tunnel-admin.yml`).
  2. Local application test bindings strictly on `127.0.0.1` within the `standalone` development profile.
- **Valkey Cache Standard (ADR-0005):** Cache scaffolding uses **Valkey** (`valkey/valkey:8.1-alpine`, BSD-3-Clause). Any residual references to **Redis®** (e.g., `status.py` legacy container classification `-redis` or RESP wire-protocol notes) are strictly nominative.
- **Shared Responsibility Disclaimer:** Stratum isolates organizations and tiers through Linux kernel network namespaces and `DOCKER-USER` firewall rules, **not** physical hardware isolation. Operators remain responsible for host patching, admin credentials/MFA, backups, and mitigating intra-network lateral risk within shared application bridges (`stratum_<org>_internal` in standard `multi-org` or `stratum_applications` in standard `unique-org`) by deploying `*-dedicated` profiles for high-risk workloads.

---

## 7. Architectural Credits, Ownership & Upward Model

* **Architecture & Systems Design:** Sandra Gabriela Puerto Torres (SGPT)
* **Commercial Brand & Distributor:** Isora Cloud Group
* **Profiles & Social:** [GitHub: @sandra-puerto](https://github.com/sandra-puerto) · [LinkedIn: Sandra Gabriela Puerto Torres](https://www.linkedin.com/in/sandra-puerto/) · [sandrapuerto.com](https://sandrapuerto.com)
* **AI Implementation & Engineering:**
  * **Google Antigravity AI:** Autonomous CLI engineering, test suite, security hardening, and dynamic configuration architecture.
  * **DeepSeek:** Initial foundational command structure and v1 prototype engineering.

* **Websites:** [https://stratum.isora.com.co](https://stratum.isora.com.co) · [https://sandrapuerto.com](https://sandrapuerto.com)
* **General Inquiries:** [contact@isora.com.co](mailto:contact@isora.com.co)
* **Security Operations:** [security@isora.com.co](mailto:security@isora.com.co)
* **Legal & IP:** [legal@isora.com.co](mailto:legal@isora.com.co)
* **Core Platform:** [Stratum-Core](https://github.com/sandra-puerto/stratum-core)

---

## 8. License

This project is licensed under the **Apache License, Version 2.0 (Apache-2.0)**. See [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

---

## 9. Legal Disclaimer & Trademarks Notice

> **IMPORTANT LEGAL NOTICE / AVISO LEGAL:**  
> **No Guarantee of Outcome (Obligación de medio, no de resultado):**  
> `stratum-cli` is an administrative utility and reference orchestrator provided on an **"AS IS"** and **"AS AVAILABLE"** basis, without warranties of any kind. While `stratum-cli` automates provisioning and isolation audits according to isolation-by-design patterns, it does **NOT** guarantee absolute security, uptime, or regulatory certification. Operators remain solely responsible for validating credentials, managing backups, and securing host environments.

### Trademarks & Nominative Fair Use

All product names, trademarks, registered trademarks, service marks, and company names mentioned in this tool and documentation (including **Docker®**, **PostgreSQL®**, **MongoDB®**, **Nginx®**, **Valkey™**, **Redis®** [strictly nominative RESP wire-protocol compatibility], **Python®**, **Tailscale®**, and **Cloudflare®**) are the property of their respective holders. Their use is strictly nominative and descriptive, and does not imply affiliation, sponsorship, or endorsement.
