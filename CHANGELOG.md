# Changelog — Stratum-CLI

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [3.1.0] - 2026-11-22

### Added
- **Valkey 8.1 ACL Engine (`stratum_cli/engines/valkey.py`):** Registered `-e valkey` across `db create`, `db drop`, and `db rotate-password`, managing `/data/users.acl` (`~<org>_<svc>:* &<org>_<svc>:*` + disabled dangerous/admin commands) and executing live zero-downtime `ACL LOAD` via container-local `stratum_acl`.
- **PostgreSQL Schema Hardening:** Added explicit `REVOKE CREATE ON SCHEMA public FROM PUBLIC;` alongside `REVOKE ALL ON SCHEMA public FROM PUBLIC`.
- **Gateway Bay Reconciliation (`sync_gateway_bays` & `doctor --reconcile`):** Connects `stratum-gateway-npm` to every `stratum.role=bay` network and atomically regenerates `stratum-core/gateway/docker-compose.bays.yml`.
- **Pre-Flight Network & Pool Audits (`doctor` & `status`):** Added `check_daemon_pool_config` (`/etc/docker/daemon.json` `10.200.0.0/16` `/28` + `live-restore`), `check_host_route_collisions`, `collect_network_occupancy` (`/28` `%` occupancy alerts >80%), and `stratum.*` Docker label discovery.

### Changed
- **`stratum org create/delete`:** Now manages both `stratum-org/.env` and `tunnel/.env` (`0600`), omits `--tunnel-subnet` in favor of Docker's `/28` daemon pool, and reconciles Central NPM bay attachments automatically.
- **`stratum route add`:** Generates vhosts using `include /tmp/stratum_http_listen.conf;` (`${ROUTER_DMZ_IP}:80`) so `org_internal` never exposes `:80`.
- **`stratum doctor`:** Updated port binding & profile conflict checks to enforce explicit exclusive workload modes (`delegated` | `isolated` | `test`) and reject retired profile names.

### Removed *(BREAKING)*
- Removed `stratum route unique-org`, `validate_unique_org_upstream`, `validate_unique_org_port`, `--tunnel-subnet`, `docs/OVERLEAF_INTEGRATION.md`, and legacy `unique-org`/`stratum_applications`/`stratum-apps-gatekeeper` logic.

---

## [3.0.0] - 2026-11-22

### Added
- Organization island lifecycle (`stratum org create/delete`), `db drop`/`rotate-password`, `--password-stdin`, offline-first `stratum secret`, isolation `doctor`, and `THIRD-PARTY-NOTICES.md`.

---

## [2.0.0] - 2026-10-24

### Added
- Initial multi-engine `stratum-cli` release supporting PostgreSQL, MongoDB, Nginx routing, backups, status, and diagnostics.
