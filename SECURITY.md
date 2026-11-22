# Security Policy — Stratum-CLI

**Maintainer & Architect:** Sandra Gabriela Puerto Torres (SGPT) / Isora Cloud Group  
**Security Operations:** security@isora.com.co  
**General Contact:** contact@isora.com.co  
**Version:** 3.0.0  

---

## 1. Supported Versions

| Version | Supported | Notes |
|---|---|---|
| 3.0.x | Yes | Active security hardening (`<org>_<service>` DB roles, stdin SQL/JS, `scram-sha-256`, `doctor` isolation audits, Valkey defaults) |
| 2.0.x | Security fixes only | Legacy `<org>` shared-role model; upgrade to `3.0.0` recommended |
| < 2.0 | No | Unsupported |

---

## 2. Security Architecture Guarantees & Shared Responsibility

### 2.1 Implemented Controls in `stratum-cli`
- **Dedicated Per-Service Database Roles (`<org>_<service>`):** Eliminates cross-service lateral movement inside an organization and enforces idempotent `db create` (no silent password rotation without `--rotate-password`).
- **PostgreSQL Hardening:** Enforces `password_encryption = scram-sha-256`, executes `REVOKE ALL ON DATABASE "<db>" FROM PUBLIC;` and `REVOKE ALL ON SCHEMA public FROM PUBLIC;`, streams SQL via `stdin` (`ON_ERROR_STOP=1`, eliminating `DO $$` interpolation), and injects `PGPASSWORD` strictly via child process environment.
- **MongoDB Least Privilege:** Assigns `readWrite` on `<org>_<service>` by default (`dbAdmin` requires explicit `--with-db-admin`), executes `mongosh --quiet --file /dev/stdin`, and authenticates inside JavaScript via `process.env.MONGO_ADMIN_USER` / `process.env.MONGO_ADMIN_PASS`.
- **Zero Public Ports & Isolation Audits (`stratum doctor`):** Verifies `internal: true` on blind networks, `enable_icc=false` on egress/outbound, engine confinement off DMZ/apps, `NPM_ADMIN_BIND` restriction (`127.0.0.0/8`, `::1`, or Tailscale `100.64.0.0/10`), `127.0.0.1`-only bindings in `standalone`, incompatible profile detection, and `DOCKER-USER` rules (`stratum-firewall.sh verify`).
- **Offline-First Entropy (`stratum secret` & `stratum org create`):** Generates `0600` `.env` secrets locally using OS CSPRNG + hardware jitter + HMAC-SHA512 without outbound telemetry by default.

### 2.2 Shared Responsibility Disclaimer
Stratum-CLI automates provisioning and topological auditing according to isolation-by-design patterns (`Linux kernel network namespaces + DOCKER-USER`), **not** physical hardware isolation. Deploying operators remain solely responsible for host OS patching, kernel firewall persistence, securing admin credentials/MFA (such as NPM `:81` or Cloudflare Access), rotating secrets, and mitigating intra-network lateral risk within shared standard application networks (`stratum_<org>_internal` or `stratum_applications`) by selecting `*-dedicated` profiles for high-risk workloads.

---

## 3. Reporting a Vulnerability

**Do not report security vulnerabilities via public GitHub issues.**

Send reports privately to **security@isora.com.co** including:
1. Description and affected component/command (`org`, `db`, `route`, `doctor`, `secret`, `engines`).
2. Minimal steps to reproduce.
3. Potential impact on tenant isolation or credential confidentiality.

Reports are acknowledged within 48 hours and coordinated disclosure is managed with the reporter.
