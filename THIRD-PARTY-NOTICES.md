# Third-Party Notices & Upstream Software Licenses — Stratum-CLI

> **Informational Notice — Not Legal Advice:**  
> `stratum-cli` itself (the Python administrative control plane, CLI controllers, tests, and documentation created by Sandra Gabriela Puerto Torres / Isora Cloud Group, with AI engineering assistance from Google Antigravity AI and DeepSeek) is distributed under the **Apache License, Version 2.0 (Apache-2.0)**.  
>  
> When operating `stratum-cli` against `stratum-core`, `stratum-org`, and Tier 3 workloads, operators pull and execute upstream software and container images from their respective distributors under each project's own license terms. This inventory is provided strictly for planning and transparency **without constituting legal advice**. Before offering any Stratum deployment as a hosted or commercial managed service, review flagged items (`[LEGAL-REVIEW-REQUIRED]`) with qualified intellectual property counsel.

---

## 1. CLI Runtime & Orchestrated Core Images

| Project / Image | Role in Stratum Ecosystem | Upstream License | Commercial / Operational Notes |
| :--- | :--- | :--- | :--- |
| **Python 3.10+ Standard Library** | Zero-dependency runtime for `stratum-cli` | **PSF License 2.0** | Permissive; zero external PyPI runtime packages required. |
| **`valkey/valkey:8.1-alpine`** | Sovereign in-memory cache, locks & queues (`stratum org create`, `status`, `doctor`) | **BSD-3-Clause** (Linux Foundation) | Permissive. Replaces source-available Redis >= 7.4 (RSALv2/SSPLv1/AGPLv3). Retain upstream notices. |
| **`postgres:16-alpine`** | Relational database engine provisioned via `stratum db` (`scram-sha-256`) | **PostgreSQL License** (Permissive, MIT/BSD-style) | Permissive. Retain upstream copyright notice. |
| **`mongo:8.0`** | Document database engine provisioned via `stratum db` (`rs0`) | **SSPL v1** (Server Side Public License v1) | **[LEGAL-REVIEW-REQUIRED — HIGH]:** SSPL v1 Section 13 imposes copyleft source-release conditions when offering database functionality as a third-party hosted/managed service. Review with legal counsel prior to commercial SaaS/managed offering. |
| **`nginx:1.28-alpine`** | L4 TCP stream proxy, org boundary router (`stratum route`), `unique-org` gatekeeper | **BSD-2-Clause** | Permissive. |
| **`jc21/nginx-proxy-manager:2.12.3`** | Web L7 multiplexer & admin UI (`unique-org`, assisted via `stratum route unique-org`) | **MIT License** *(bundles OpenResty / Certbot / Node components)* | Review bundled Alpine/Certbot packages if redistributing customized images. |
| **`cloudflare/cloudflared:2026.2.0`** | Outbound Zero Trust Tunnel daemon (`stratum_egress`) | **Apache-2.0** | Permissive code license; runtime operation requires compliance with Cloudflare Zero Trust Service Terms. |
| **`nextcloud:31-apache`** | Collaborative storage workload (`--push-target` WebSockets) | **AGPL-3.0** | **[LEGAL-REVIEW-REQUIRED — MEDIUM/HIGH]:** Network users receive source rights under AGPL-3.0 if modified; trademarks governed by Nextcloud Trademark Policy. |
| **`sharelatex/sharelatex:5.5.0`** *(Overleaf CE)* | Collaborative LaTeX workload | **AGPL-3.0** | **[LEGAL-REVIEW-REQUIRED — MEDIUM/HIGH]:** Modified SaaS/managed deployments trigger AGPL-3.0 source obligations; trademarks governed by Overleaf Trademark Policy. |

---

## 2. Nominative Trademark Fair Use Notice

All references to third-party trademarks (including **Docker®**, **PostgreSQL®**, **MongoDB®**, **Nginx®**, **Valkey™**, **Cloudflare®**, **Tailscale®**, **Python®**, and **Redis®** — cited strictly in a nominative sense when documenting legacy container classification or **RESP** wire-protocol compatibility) remain the exclusive property of their respective trademark owners and do not imply endorsement, sponsorship, or affiliation.
