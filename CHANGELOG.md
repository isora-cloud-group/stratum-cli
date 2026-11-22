# Changelog — Stratum-CLI

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [3.0.0] - 2026-11-22

### Added
- **Organization Island Lifecycle (`stratum org`):** Added `stratum org create` (copies non-secret scaffold from sibling `stratum-org` when available, writes `.env` with `0600` permissions on POSIX, Valkey `valkey/valkey:8.1-alpine` defaults, optional `--tunnel-subnet`, `--dry-run`, offline entropy) and `stratum org delete` (interactive or `--yes` confirmation, path traversal guards, Compose teardown, network/volume cleanup).
- **Database Deprovisioning & Credential Rotation (`stratum db`):** Added `stratum db drop` (`--dry-run`, `--yes`), `stratum db rotate-password` (`--password-stdin`, `--dry-run`), and `stratum db create` flags `--rotate-password`, `--password-stdin`, `--with-db-admin`, and `--dry-run`.
- **Nextcloud `/push` & `unique-org` Gatekeeper Helper (`stratum route`):** Added `--push-target` (`location /push` WebSockets) and `--ingress-subnet` to `stratum route add`, plus `stratum route unique-org <project> [--port] [--domain] [--check]` validating `^app-[a-z0-9][a-z0-9-]{0,48}$`, allowlisted ports `{80, 3000, 7867, 8000, 8080}`, and emitting exact NPM custom headers.
- **Comprehensive Isolation Auditor (`stratum doctor`):** Added binary `[PASS]` / `[FAIL]` / `[INFO]` checks with exit code `1` on failures, covering network `internal: true`, `stratum_egress` / `stratum_gateway_internal` cardinality, `stratum_outbound`, Zero Public Ports (`ipaddress` check on `NPM_ADMIN_BIND` and `standalone`-only app loopback binds), DB/Valkey engine confinement, incompatible profile detection, `stratum-firewall.sh verify`, and `--live-probes`.
- **Valkey & `unique-org` Status Discovery (`stratum status`):** Added `-valkey` (`Org Valkey Cache`) and `unique-org` gateway containers (`stratum-gateway-cloudflared`, `stratum-gateway-npm`, `stratum-apps-gatekeeper`) with anchored container name filters.
- **License Governance & CI Hardening:** Added `THIRD-PARTY-NOTICES.md`, LF `.gitattributes` rules, Python `3.10–3.13` test matrix, `actionlint`, and `gitleaks` in `.github/workflows/ci.yml`.

### Changed
- **Unified Canonical Slug Regex:** Enforced `^[a-z][a-z0-9-]{0,31}$` in `stratum_cli/core/config.py` for organization and service/project slugs, plus `validate_cache_image` favoring Valkey over source-available Redis.
- **Docker Stdin Streaming (`core/docker.py`):** Added `stdin_data` (`docker exec -i`) and secret-safe `-e VAR` environment passing; added secret redaction in `DockerExecutionError`.
- **Offline-Default Entropy (`core/entropy.py` & `stratum secret`):** Switched `offline_mode=True` by default for OpSec (`--atmospheric` opt-in) and replaced modular indexing with unbiased rejection sampling.
- **Bilingual i18n (`core/i18n.py`):** Replaced deprecated `locale.getdefaultlocale()` with `locale.getlocale()` and completed EN/ES messages.

### Security
- **Per-Service DB Isolation & Idempotency:** Migrated PostgreSQL and MongoDB tenant roles from shared `<org>` to dedicated `<org>_<service>` roles (`<= 63` chars) and prevented silent password overwriting when re-running `db create` without `--rotate-password`.
- **PostgreSQL & MongoDB Hardening:** Enforced `SHOW password_encryption = scram-sha-256`, `REVOKE ALL ON DATABASE ... FROM PUBLIC`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`, stdin SQL streaming without `DO $$` password interpolation, `readWrite`-only default MongoDB role, `mongosh --quiet --file /dev/stdin` with `db.getSiblingDB("admin").auth(process.env.MONGO_ADMIN_USER, process.env.MONGO_ADMIN_PASS)`, and `0600` backup permissions.

---

## [2.0.0] - 2026-10-24

### Added
- Multi-engine database provisioner supporting PostgreSQL and MongoDB.
- Automated continuous spherical physical entropy harvester (`stratum secret`) mixing OS CSPRNG, CPU jitter, and atmospheric entropy.
- Route management command controller (`stratum route add`, `list`, `remove`, `reload`).
- Comprehensive diagnostic engine (`stratum doctor`) and real-time status reporting (`stratum status`).
- Bilingual internationalization engine supporting English (`en`) and Spanish (`es`).
- Automated unittest suite with 100% pass rate.
- Apache-2.0 licensing.

### Security
- Replaced subshell invocations with discretized argument lists to prevent shell injection.
- Enforced strict alphanumeric identifier validation on tenant and database names.
