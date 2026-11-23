# Third-Party Notices & Upstream Software Licenses — Stratum-CLI

> **Informational Notice — Not Legal Advice:**  
> `stratum-cli` itself (created by Sandra Gabriela Puerto Torres / Isora Cloud Group, with AI engineering assistance from Google Antigravity AI and DeepSeek) is distributed under **Apache-2.0**. Upstream container images pulled during orchestration remain governed by their own licenses.

---

## 1. CLI Runtime & Orchestrated Images

| Project / Image | Role in Stratum Ecosystem | Upstream License | Commercial / Operational Notes |
| :--- | :--- | :--- | :--- |
| **Python 3.10+ Standard Library** | Zero-dependency runtime for `stratum-cli` | **PSF License 2.0** | Permissive; zero external PyPI packages (`dependencies = []`). |
| **`valkey/valkey:8.1-alpine`** | Sovereign in-memory ACL cache & queue broker (`-e valkey`) | **BSD-3-Clause** | Permissive. Replaces source-available Redis >= 7.4. Retain upstream notices. |
| **`postgres:16-alpine`** | Central relational engine (`-e postgres`) | **PostgreSQL License** | Permissive. |
| **`mongo:8.0`** | Central document engine (`-e mongo`, `rs0`) | **SSPL v1** | **[LEGAL-REVIEW-REQUIRED — HIGH]:** Section 13 imposes source-release obligations if offered as a third-party hosted/managed service. |
| **`nginx:1.28-alpine`** | L4 TCP stream proxy & org boundary router (`stratum route`) | **BSD-2-Clause** | Permissive. |
| **`jc21/nginx-proxy-manager:2.12.3`** | Central NPM L7 multiplexer (`stratum-core/gateway/` bay sync) | **MIT License** | Review bundled Alpine/Certbot packages if redistributing customized images. |
| **`cloudflare/cloudflared:2026.2.0`** | Per-org Zero Trust Tunnel agent (`stratum-org/tunnel/`) | **Apache-2.0** | Subject to Cloudflare Zero Trust Service Terms. |
| **`nextcloud:31-apache`** | Collaborative storage workload (`--profile isolated`/`test`) | **AGPL-3.0** | **[LEGAL-REVIEW-REQUIRED — MEDIUM/HIGH]:** Network interaction users receive source rights if modified. |
| **`sharelatex/sharelatex:5.5.0`** | Collaborative LaTeX workload (`--profile isolated`/`test`) | **AGPL-3.0** | **[LEGAL-REVIEW-REQUIRED — MEDIUM/HIGH]:** Same AGPL-3.0 obligations apply to modified managed deployments. |

---

## 2. Nominative Trademark Fair Use Notice

References to **Docker®**, **PostgreSQL®**, **MongoDB®**, **Nginx®**, **Valkey™**, **Cloudflare®**, **Tailscale®**, **Python®**, and **Redis®** (strictly nominative **RESP** URI scheme / legacy container naming) belong to their respective owners and do not imply endorsement.
