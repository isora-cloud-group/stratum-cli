# CLAUDE.md — Stratum-CLI Guidelines & Development Directives

> **«Aislamiento por diseño, no por disciplina»** — *(“Isolation by design, not by discipline”)*

## Repository Overview
`stratum-cli` is the zero-runtime-dependency command-line orchestrator and administrative control plane for the **Stratum Sovereign Multi-Tenant Architecture** (v3.0.0). It manages sovereign organization islands (`stratum org`), least-privilege per-service databases (`stratum db`), declarative Nginx & `unique-org` gatekeeper routes (`stratum route`), isolated tenant backups (`stratum backup`), offline-by-default cryptographic secret generation (`stratum secret`), and kernel/network isolation diagnostics (`stratum doctor`).

## Key Design Principles
1. **Zero External Runtime Dependencies:** The CLI relies exclusively on the Python 3.10+ standard library (`argparse`, `dataclasses`, `hmac`, `hashlib`, `ipaddress`, `secrets`, `pathlib`, `subprocess`, `json`, `re`). Do NOT add third-party dependencies to `pyproject.toml`.
2. **Canonical Slugs & Least Privilege:** Organization and service slugs strictly enforce `^[a-z][a-z0-9-]{0,31}$` via `validate_slug` and `validate_tenant_identifier` in `stratum_cli/core/config.py` (producing `<org>_<service>` roles/databases `<= 63` chars). `unique-org` upstreams enforce `^app-[a-z0-9][a-z0-9-]{0,48}$` and allowlisted ports `{80, 3000, 7867, 8000, 8080}`.
3. **Zero CLI-Arg Secrets & Command Injection Prevention:** All system calls use `subprocess.run(..., shell=False)` with list arguments. SQL (`psql -v ON_ERROR_STOP=1`) and MongoDB JS (`mongosh --quiet --file /dev/stdin`) payloads stream via `stdin` (`docker exec -i`), while admin passwords travel strictly via child environment variables (`-e VAR` without `=VALUE`).
4. **Zero Public Ports (`0.0.0.0` Prohibited):** `stratum doctor` enforces `internal: true` on blind networks, `enable_icc=false` on `stratum_egress`/`stratum_outbound`, engine confinement off DMZ/apps, incompatible profile rejection, and port-binding checks (`NPM_ADMIN_BIND` limited to loopback or Tailscale `100.64.0.0/10`; app host ports allowed only on `127.0.0.1` in `standalone`).
5. **Valkey Migration (ADR-0005):** Cache scaffolding uses `valkey/valkey:8.1-alpine` (BSD-3-Clause); references to Redis® are strictly nominative for RESP wire-protocol compatibility or legacy container discovery.
6. **Offline-First Physical Entropy Sponge:** `core/entropy.py` defaults to `offline_mode=True` (no outbound calls unless `--atmospheric` is explicitly requested) using unbiased rejection sampling over OS CSPRNG + hardware jitter + HMAC-SHA512.

## Testing & Quality Assurance
```bash
# Run the complete unit test suite:
python -m unittest discover -s tests -v

# Validate workflows and secrets via Docker:
docker run --rm -v "$PWD:/repo:ro" -w /repo rhysd/actionlint:1.7.7
docker run --rm -v "$PWD:/repo:ro" zricethezav/gitleaks:v8.24.2 detect --source=/repo --verbose --no-banner
```

## Attribution & Legal
- **Author & Copyright:** Sandra Gabriela Puerto Torres (SGPT) / Isora Cloud Group
- **AI Engineering:** Google Antigravity AI & DeepSeek
- **License:** Apache License, Version 2.0 (Apache-2.0)
- **Version:** 3.0.0
