# Security Policy — Stratum-CLI

**Maintainer & Architect:** Sandra Gabriela Puerto Torres (SGPT) / Isora Cloud Group  
**Security Operations:** security@isora.com.co  
**General Contact:** contact@isora.com.co  
**Version:** 3.1.0  

---

## 1. Supported Versions

| Version | Supported | Notes |
|---|---|---|
| 3.1.x | Yes | Universal `stratum-org` + bays sync, `-e valkey` ACL driver, `REVOKE CREATE ON SCHEMA public`, `daemon.json` `/28` & route overlap checks, `delegated`/`isolated`/`test` doctor checks |
| < 3.1 | No | Legacy `unique-org` / embedded org-DB model retired |

---

## 2. Implemented Controls & Shared Responsibility

### 2.1 Implemented Controls in `stratum-cli`
- **Dedicated Per-Service Isolation (`<org>_<service>`):** Enforced identically across PostgreSQL, MongoDB, and Valkey (`~<org>_<svc>:* &<org>_<svc>:*`) without silent credential rotation.
- **PostgreSQL Hardening:** Enforces `scram-sha-256`, `REVOKE ALL ON DATABASE "<db>" FROM PUBLIC`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, stdin SQL streaming, and `-e PGPASSWORD`.
- **Valkey 8.1 ACL Hardening (`-e valkey`):** Writes `0600` ACL rules disabling dangerous/admin commands (`-acl`, `-config`, `-module`, `-debug`, `-shutdown`, `-flushall`, `-flushdb`, `-keys`, etc.) and triggers live `ACL LOAD` via container-local `stratum_acl` token (zero secrets in CLI argv).
- **MongoDB Least Privilege:** Assigns `readWrite` only unless `--with-db-admin` is requested; streams `mongosh --file /dev/stdin`.
- **Isolation & Bay Auditor (`stratum doctor`):** Verifies host routes (`10.200-201.0.0/16`), `/etc/docker/daemon.json` `/28` pool + `live-restore`, `/28` >80% alerts, bay 2-member integrity (`--reconcile`), `internal: true`, `enable_icc=false`, `NPM_ADMIN_BIND`, `--profile test` loopback bindings, profile exclusivity (`delegated`/`isolated`/`test`), `.env` `0600` perms, and `DOCKER-USER` rules.

### 2.2 Residual Risks & Shared Responsibility
Stratum-CLI automates provisioning and audits without guaranteeing immunity against host/kernel compromise. Operators must secure NPM `:81` behind SSH/Tailscale with MFA (mitigating Central NPM L7 blast radius across connected bays), verify kernel firewall controls directly on a real Linux host, and run untrusted/high-risk workloads under `--profile isolated`.

---

## 3. Reporting a Vulnerability

Send reports privately to **security@isora.com.co** (never public GitHub issues); reports are reviewed on a voluntary, best-effort basis (community open-source project; no commercial SLA).
