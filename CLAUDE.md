# CLAUDE.md — Stratum-CLI Guidelines & Development Directives

> **«Aislamiento por diseño, no por disciplina»** — *(“Isolation by design, not by discipline”)*

## Repository Overview
`stratum-cli` is the zero-runtime-dependency command-line orchestrator and administrative control plane for the **Stratum Sovereign Multi-Tenant Architecture**. It automates database provisioning, L7 route generation, cryptographic secret creation, backups, and platform health checks.

## Key Design Principles
1. **Zero External Runtime Dependencies:** The CLI relies exclusively on the Python standard library (`argparse`, `dataclasses`, `hmac`, `hashlib`, `secrets`, `pathlib`, `subprocess`, `json`, `re`). Do NOT add third-party dependencies (`click`, `requests`, `pydantic`) to runtime requirements.
2. **Deterministic Identifiers:** All tenant and service slugs must strictly conform to `^[a-z0-9]+(?:-[a-z0-9]+)*$` via `validators.py`.
3. **Command Injection Prevention:** All system calls must invoke `subprocess.run(..., shell=False)` with arguments passed as structured lists.
4. **Physical Entropy Sponge:** Cryptographic generation in `core/entropy.py` mixes system PRNG with timing and environmental noise through HMAC-SHA512.

## Testing & Quality Assurance
```bash
# Run the complete test suite (24+ tests) using standard library unittest:
python -m unittest discover -s tests

# Check linting and code style:
python -m flake8 stratum_cli tests
```

## Attribution & Legal
- **Author & Copyright:** Sandra Gabriela Puerto Torres / Isora Cloud Group
- **License:** Apache License, Version 2.0 (Apache-2.0)
- **Version:** 2.0.0
