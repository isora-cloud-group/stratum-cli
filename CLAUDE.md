# CLAUDE.md — Stratum-CLI Guidelines & Development Directives

> **«Aislamiento por diseño, no por disciplina»** — *(“Isolation by design, not by discipline”)*

## Repository Overview
`stratum-cli` is the zero-dependency command-line orchestrator and administrative control plane for the **Stratum Sovereign Multi-Tenant Architecture** (v3.1.0). It manages universal `stratum-org` + `tunnel/` organizational islands and Central NPM bay sync (`stratum org`), least-privilege per-service databases and **Valkey 8.1 ACL** users (`stratum db` across `postgres`, `mongo`, `valkey`), declarative router vhosts (`stratum route`), isolated tenant backups (`stratum backup`), offline-by-default secret generation (`stratum secret`), subnet/label health (`stratum status`), and security/reconciliation audits (`stratum doctor [--reconcile]`).

## Key Design Principles
1. **Zero External Runtime Dependencies:** Exclusively Python 3.10+ stdlib (`dependencies = []` in `pyproject.toml`). Never add third-party packages.
2. **Label-Driven Discovery (`stratum.*`) & Bay Persistence (`a + b + c`):**
   - Containers and networks use `stratum.org`, `stratum.role`, and `stratum.mode` Docker labels cleanly with safe container-name fallbacks.
   - `stratum org create/delete` and `stratum doctor --reconcile` manage both live Central NPM attachments (`docker network connect/disconnect`) and atomic regeneration of `stratum-core/gateway/docker-compose.bays.yml`.
3. **Canonical Slugs, Least Privilege & Zero CLI-Arg Secrets:**
   - Enforces `^[a-z][a-z0-9-]{0,31}$` and `<org>_<service>` identifiers (`<= 63` chars).
   - PostgreSQL validates `scram-sha-256` and runs `REVOKE ALL ON DATABASE ... FROM PUBLIC`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`, and `REVOKE CREATE ON SCHEMA public FROM PUBLIC`.
   - MongoDB assigns `readWrite` only unless `--with-db-admin` is requested.
   - Valkey (`-e valkey`) manages prefix-scoped ACL rules (`~<org>_<svc>:* &<org>_<svc>:*` with `-@dangerous -acl -config -module -debug -shutdown -flushall -flushdb -save -bgsave -bgrewriteaof -replicaof -slaveof -keys`) in `/data/users.acl` (`0600`) and executes live `ACL LOAD` via container-local `stratum_acl`.
   - All subprocesses use `shell=False` and pass secrets via `stdin` or `-e VAR` env vars.
4. **Zero Public Ports & Network/Profile Governance (`stratum doctor`):**
   - Checks `/etc/docker/daemon.json` (`10.200.0.0/16` `/28` pool + `live-restore`), host route overlap against `10.200.0.0/16` & `10.201.0.0/16`, `/28` IP occupancy alerts (`>80%`), `internal: true` networks, `enable_icc=false` NAT bridges (`stratum_tunnel`, `stratum_outbound`, `stratum_npm_admin_local`, `*_test_local`), bay cardinality (`2` members), Zero Public Ports (`NPM_ADMIN_BIND` loopback/Tailscale CGNAT; `--profile test` loopback only), exclusive modes (`delegated` | `isolated` | `test`), `.env` `0600` perms, and `DOCKER-USER` firewall (`stratum-firewall.sh verify`).

## Testing & Quality Assurance
```bash
python -m unittest discover -s tests -v
docker run --rm -v "$PWD:/repo:ro" -w /repo rhysd/actionlint:1.7.7
docker run --rm -v "$PWD:/repo:ro" zricethezav/gitleaks:v8.24.2 detect --source=/repo --verbose --no-banner
```

## Attribution & Legal
- **Architect, Designer & Project Owner:** Sandra Gabriela Puerto Torres (SGPT) / Isora Cloud Group *(architect and designer; not the code creator)*
- **Code Generation & AI Engineering:** Google Antigravity AI · DeepSeek *(initial v1 code generation)*
- **License:** Apache License, Version 2.0 (Apache-2.0)
- **Version:** 3.1.0
