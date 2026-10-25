# Overleaf Community Edition Integration & Architecture
**Platform:** Stratum-Core Orchestration Engine  
**Author:** Sandra Gabriela Puerto Torres  

---

## 1. Architectural Overview

The integration between **Stratum-Core** and **Overleaf Community Edition** follows a strict separation of concerns, ensuring maximum tenant isolation and performance.

### 1.1 The Multi-Tenant Persistence & In-Memory Layer
Overleaf relies on two engines:
- **MongoDB (Stratum-Core Persistence):** Serves as the primary document store for users, projects, and metadata. Each tenant gets an isolated database (e.g., `sgpt_overleaf`) provisioned automatically via `stratum db create <org> <service> -e mongo`.
- **Redis (Sovereign Local In-Memory Bus):** Overleaf requires Redis for real-time collaborative editing (WebSockets, document locks, operational transforms, and Pub/Sub). Following Stratum's Zero-Trust model, Redis runs as a dedicated, private container within each tenant's sovereign island. This isolates credentials per tenant, mitigates cache collisions, and is designed to restrict real-time editing sessions to the tenant's containerized boundary.

### 1.2 Ingress & The 3-Tier Sovereign Island Boundary
External requests reach Overleaf through Stratum's decoupled Zero-Trust topology:
1. **Inbound Edge Tunnels:** Cloudflare Zero Trust Tunnels run sovereignly inside the tenant's island (`stratum-org`, container `stratum-tunnel-<org>`), attaching dynamically to `stratum_gateway_internal` to deliver traffic to Nginx Proxy Manager (NPM) with zero restarts of the platform core.
2. **Platform DMZ (stratum-core/dmz):** NPM demultiplexes and forwards HTTP/WebSocket streams over the isolated `stratum_dmz` bridge to the tenant's organization island.
3. **Organization Boundary Client (stratum-org):** Managed deterministically via `stratum route add <org> overleaf --domain <domain>`. The dual-homed Layer 7 proxy (`stratum-org-<org>-nginx`) terminates DMZ traffic and proxies it internally over `stratum_<org>_internal` to the Overleaf workload (which uses alias `overleaf` on port 80). Overleaf publishes zero host ports and never joins `stratum_dmz` directly.

---

## 2. Limitations of Overleaf Community Edition

When deploying Overleaf in a multi-tenant corporate or educational environment, it is critical to understand the built-in constraints of the open-source **Community Edition (CE)** versus Server Pro.

### 2.1 Missing Access Control & LDAP
- **No SSO/SAML/LDAP:** CE does not natively support SSO or Active Directory integration. Users must sign up manually.
- **Admin Panel:** CE lacks an internal administrative panel for managing users across the instance.
- *Mitigation:* Stratum handles security at the Gateway layer using **Cloudflare Access**, providing an external IdP (Google, Azure AD, SAML) before any request even touches Overleaf.

### 2.2 Compilation Limits & Timeout Edge Cases
- **Single Server Compiler:** CE runs the LaTeX compiler locally inside the container (or heavily relies on a single host thread). It lacks the distributed compilation farm available in Pro.
- **Timeout Edge Case:** Large LaTeX documents (especially TikZ diagrams or heavy bibliographies) might hit the default compiler timeout.
- *Mitigation:* Ensure `docker-compose.yml` for Overleaf specifies appropriate limits and modify the Overleaf settings (`TEX_LIVE_DOCKER_IMAGE`) if full TeXLive is needed instead of the minimal image.

### 2.3 Collaboration Limitations
- **Track Changes & History:** Advanced track changes, full project history (Git integration), and sync features are locked behind the Pro version.
- **Chat:** The internal chat module is often disabled or unsupported in CE.

---

## 3. Known Edge Cases in Stratum Environments

### 3.1 WebSockets & Real-time Collaboration (NPM Settings)
Overleaf requires WebSockets for real-time typing. If users complain about "Connection Lost" or "Reconnecting...", the edge case is usually in the Gateway:
- **Solution:** Ensure that in Nginx Proxy Manager (NPM), the option **"WebSockets Support"** is strictly enabled for the proxy host pointing to the tenant's Overleaf instance.

### 3.2 LaTeX Compiler Sandboxing (Docker in Docker)
By default, Overleaf Sandboxed compiles use Docker inside Docker (DinD) for security.
- **Limitation:** In highly restricted environments (like Stratum's security baseline with `no-new-privileges`), mapping `/var/run/docker.sock` to the tenant container can create a privilege escalation vector.
- **Mitigation:** Stratum strongly recommends using local compilation instead of sandboxed DinD for trusted multi-tenant internal environments, or isolating the compiler node entirely. Set `OVERLEAF_ALLOW_PUBLIC_ACCESS=false`.

### 3.3 MongoDB Authentication Delays
During initial provisioning of a heavy VPS load, MongoDB might take up to 30 seconds to become healthy.
- **Edge Case:** If `stratum db create` is run exactly as MongoDB is initializing its WiredTiger cache, `mongosh` might throw an EOF error.
- **Mitigation:** `stratum-cli` relies on healthchecks. Ensure the core database stack is marked as `healthy` before provisioning.

---

## 4. Best Practices for Junior Engineers

1. **Never share the root MongoDB password:** Always use `stratum db create <org> <service> -e mongo` to generate a restricted, unique user.
2. **Review Gateway Rules:** When onboarding a tenant's sovereign tunnel, remember that the Cloudflare Tunnel must have the correct Access Policies to prevent unauthorized registration on the Overleaf instance.
3. **Backups are Per-Tenant:** Run `stratum backup` regularly. Overleaf project data cannot be reconstructed if MongoDB is lost.
