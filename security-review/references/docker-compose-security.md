# Docker Compose Security Reference Specification (Single-Host Linux Workstation)

## Overview

This specification defines rule-based security checks for Docker Compose deployments on a single-user Linux workstation, with all container ports bound to `127.0.0.1` and no intentional external ingress.
The document is designed for an automated security review tool that audits `docker-compose.yml`, `.env`, `Dockerfile`, and related infrastructure files, with severities calibrated to a non-cloud, single-host context.

The primary threat model focuses on local privilege escalation, container escape, insider threat, and secrets exfiltration rather than exposure to the public internet.
Guidance draws on the OWASP Docker Security Cheat Sheet and CIS Docker Benchmark, adapted for a self-hosted workstation scenario.[^1][^2][^3]

## Threat Model and Severity Calibration

### Assumptions

- Host OS: Linux (single-user workstation, e.g. Ubuntu, Pop!_OS, Debian)
- Network: No intended externally reachable ports; all Compose `ports:` bindings should target `127.0.0.1` unless explicitly documented otherwise.[^4]
- No Kubernetes, no cloud metadata endpoints, no cloud IAM or registry RBAC.
- The Docker daemon runs locally with root privileges; membership in the `docker` group is equivalent to root on the host.[^2][^5]
- Threats: local malware, untrusted code in containers, compromised web apps reachable from localhost, and accidental misconfiguration leading to wider exposure.

### Severity Levels (Single-Host Linux Workstation)

- **Critical** – Likely full host compromise or irreversible data loss if exploited (e.g., Docker socket exposure, `privileged: true`).
- **High** – Major impact within the local environment (e.g., arbitrary code execution as host user, database credential exfiltration, uncontrolled network exposure on non-loopback interface).
- **Medium** – Significant but contained risk (e.g., log disk exhaustion, weak segmentation between local services).
- **Low** – Harder-to-exploit misconfigurations or issues with limited impact in the given context.
- **Info** – Configuration smells or recommendations, not directly exploitable.

For each rule, this spec also indicates how severity would change in a cloud / internet-exposed context.

***

## Port Binding and Network Exposure (NET)

### DC-SEC-NET-001 – Enforce localhost-only host bindings for internal services

- **Description:** Services that are only intended for local access must bind host ports explicitly to `127.0.0.1` rather than the default `0.0.0.0`.
- **Vulnerable pattern (Compose):**
  ```yaml
  services:
    db:
      image: postgres:16-alpine
      ports:
        - "5432:5432"  # binds 0.0.0.0 by default
  ```
- **Fixed pattern:**
  ```yaml
  services:
    db:
      image: postgres:16-alpine
      ports:
        - "127.0.0.1:5432:5432"  # explicit localhost binding
  ```
- **Severity (single-host):** High – accidental exposure on a non-firewalled interface can leak credentials or data to the local network.
- **Severity (cloud/public):** Critical – equivalent to publishing a database or internal admin UI directly to the internet.[^4]
- **Cloud/public note:** In a cloud VM with a public IP, `5432:5432` exposes the database to the world unless blocked by host firewall or security groups.

### DC-SEC-NET-002 – Avoid ambiguous short port syntax without IP

- **Description:** The short `"8080:8080"` syntax binds on all interfaces by default and should be treated as public exposure unless an IP is specified.
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      ports:
        - "8080:8080"  # ambiguous, 0.0.0.0
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      ports:
        - "127.0.0.1:8080:8080"  # clearly local-only
  ```
- **Severity (single-host):** Medium – workstation is generally behind NAT, but exposure on Wi-Fi/LAN may be unexpected.
- **Severity (cloud/public):** High – frequent cause of unexpected public exposure for internal dashboards, admin panels, and databases.[^4]
- **Cloud/public note:** Treat ambiguous host bindings as high risk unless explicitly tied to security group rules.

### DC-SEC-NET-003 – Document intentional 0.0.0.0 bindings

- **Description:** If a service must listen on all interfaces (e.g., for development on a shared LAN), the configuration must be explicit and documented.
- **Vulnerable pattern:**
  ```yaml
  services:
    dev-http:
      image: nginx:alpine
      ports:
        - "80:80"  # unclear if intentional
  ```
- **Fixed pattern:**
  ```yaml
  services:
    dev-http:
      image: nginx:alpine
      ports:
        - "0.0.0.0:8080:80"  # intentional external exposure for dev
      labels:
        - "security.intent=public-dev"
  ```
- **Severity (single-host):** Low – acceptable when explicitly intentional and used in trusted home/office networks.
- **Severity (cloud/public):** High – any `0.0.0.0` binding should trigger strong review.
- **Cloud/public note:** Linters should force explicit acknowledgement (labels, comments, or profiles) when mapping to 0.0.0.0 in shared or cloud environments.

### DC-SEC-NET-004 – Ensure Docker does not bypass host firewall policy

- **Description:** Docker manipulates `iptables` directly and can bypass `ufw` rules unless `DOCKER-USER` or UFW integration is configured correctly.[^6][^7]
- **Vulnerable pattern:** No `DOCKER-USER` chain rules or UFW after-rules to re-apply filtering to Docker traffic.
- **Fixed pattern (host-level, documented in repo):**
  ```bash
  # /etc/ufw/after.rules excerpt (documented in infra/README.md)
  *filter
  :DOCKER-USER - [0:0]
  -A DOCKER-USER -j ufw-user-forward
  -A DOCKER-USER -j RETURN -s 10.0.0.0/8
  -A DOCKER-USER -j RETURN -s 172.16.0.0/12
  -A DOCKER-USER -j RETURN -s 192.168.0.0/16
  -A DOCKER-USER -j DROP
  COMMIT
  ```
- **Severity (single-host):** Medium – misaligned expectations where `ufw` appears to block traffic but Docker still publishes ports.
- **Severity (cloud/public):** High – can fully negate host firewall rules, exposing services unintentionally.[^7][^6]
- **Cloud/public note:** In internet-facing hosts, explicitly managing `DOCKER-USER` is critical to ensure Docker cannot override firewall policy.

***

## Secrets and Environment Variables (SEC)

### DC-SEC-SEC-001 – Prohibit hardcoded secrets in Compose environment blocks

- **Description:** Passwords, API tokens, and private keys must not be hardcoded directly in `environment:` sections of `docker-compose.yml`.
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      environment:
        - DB_PASSWORD=supersecret
        - API_KEY=abcd1234
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      env_file:
        - .env
  ```
  ```env
  # .env (not committed, restricted permissions)
  DB_PASSWORD=supersecret
  API_KEY=abcd1234
  ```
- **Severity (single-host):** High – secrets leak via source control, screenshots, and accidental file sharing.
- **Severity (cloud/public):** High – same impact, plus potential automated scanning of public repos.
- **Cloud/public note:** Enforce pre-commit hooks or CI checks to block known secret patterns in Compose files.

### DC-SEC-SEC-002 – Protect `.env` files (permissions and VCS hygiene)

- **Description:** `.env` files must be excluded from version control and restricted to the owner on disk.
- **Vulnerable pattern:**
  ```bash
  # .gitignore
  # (no entry for .env)
  ```
  `.env` tracked in Git with mode `-rw-r--r--`.
- **Fixed pattern:**
  ```bash
  # .gitignore
  .env
  .env.*
  ```
  ```bash
  chmod 600 .env
  ```
- **Severity (single-host):** Medium – single user, but repository sync/backup may expose secrets.
- **Severity (cloud/public):** Critical – public leak of credentials once pushed to public Git.
- **Cloud/public note:** Automated scanners routinely harvest secrets from public repositories.

### DC-SEC-SEC-003 – Avoid world-readable `env_file` and secret mounts

- **Description:** Files referenced via `env_file:` or volume mounts that contain secrets must not be world-readable (`0o644`), especially on multi-user hosts.[^8][^9]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      env_file:
        - ./config/secrets.env  # mode 0644 on host
  ```
- **Fixed pattern:**
  ```bash
  chmod 600 config/secrets.env
  ```
  ```yaml
  services:
    app:
      env_file:
        - ./config/secrets.env
  ```
- **Severity (single-host):** Low–Medium – primarily protects against malware or future additional local users.
- **Severity (cloud/public):** Medium–High – more relevant on shared VMs or jump hosts with multiple user accounts.
- **Cloud/public note:** On multi-user servers, world-readable secret files significantly lower the bar for lateral movement.

### DC-SEC-SEC-004 – Prefer dedicated secret mechanisms for highly sensitive material

- **Description:** For credentials with high impact (e.g., production DB passwords, long-lived API keys), use secret files or external secret managers rather than plain environment variables.[^9][^8]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      environment:
        - STRIPE_SECRET_KEY=sk_live_...
  ```
- **Fixed pattern (local secret file mounted read-only):**
  ```yaml
  services:
    app:
      volumes:
        - ./secrets/stripe.key:/run/secrets/stripe.key:ro
      environment:
        - STRIPE_SECRET_FILE=/run/secrets/stripe.key
  ```
- **Severity (single-host):** Medium – mitigates accidental disclosure via `docker inspect` and environment dumps.[^2]
- **Severity (cloud/public):** High – secrets are often a primary pivot into cloud accounts or production systems.
- **Cloud/public note:** In Swarm/Kubernetes, use native secret APIs with encrypted at-rest storage and RBAC.[^8][^9]

### DC-SEC-SEC-005 – Treat Docker environment variables as inspectable

- **Description:** Anyone with access to the Docker socket or `docker` group can read environment variables for running containers using `docker inspect`.
- **Vulnerable pattern:**
  ```bash
  docker inspect myapp | jq '..Config.Env'
  ```
  Returns all env vars including passwords.
- **Fixed pattern:**
  - Avoid putting long-lived, high-value secrets directly in env vars when possible.
  - Restrict membership in the `docker` group and access to `/var/run/docker.sock`.
- **Severity (single-host):** High – in this model, Docker access is equivalent to root and full secret disclosure.[^5][^2]
- **Severity (cloud/public):** Critical – compromise of an app container or CI job with Docker access can leak all env-based secrets.
- **Cloud/public note:** Automated tooling and untrusted workloads should never have unrestricted Docker socket access.

***

## Container Privilege and Capabilities (PRI)

### DC-SEC-PRI-001 – Disallow `privileged: true` containers

- **Description:** `privileged: true` effectively grants the container full root access to the host kernel, defeating most container isolation.[^3][^2]
- **Vulnerable pattern:**
  ```yaml
  services:
    helper:
      image: ubuntu:22.04
      privileged: true
  ```
- **Fixed pattern:**
  ```yaml
  services:
    helper:
      image: ubuntu:22.04
      cap_add:
        - NET_ADMIN  # only if strictly needed
      security_opt:
        - no-new-privileges:true
  ```
- **Severity (single-host):** Critical – any code execution in the container can be escalated to host root.
- **Severity (cloud/public):** Critical – same impact, with larger blast radius if host is internet-exposed.
- **Cloud/public note:** In multi-tenant systems, privileged containers are generally unacceptable.

### DC-SEC-PRI-002 – Run services as non-root inside containers

- **Description:** Containers should run as an unprivileged user via `user:` in Compose or `USER` in Dockerfile.[^10][^3][^2]
- **Vulnerable pattern (Dockerfile + Compose):**
  ```dockerfile
  FROM python:3.12-slim
  # No USER directive – runs as root
  ```
  ```yaml
  services:
    app:
      build: .  # runs as root
  ```
- **Fixed pattern:**
  ```dockerfile
  FROM python:3.12-slim
  RUN useradd -m appuser
  USER appuser
  ```
  ```yaml
  services:
    app:
      build: .
      user: "1000:1000"  # or use named user if supported
  ```
- **Severity (single-host):** High – container escape or volume misuse becomes far more damaging when running as root.[^3]
- **Severity (cloud/public):** High – same impact, but with broader consequences in production clusters.
- **Cloud/public note:** Many benchmarks (including CIS) explicitly require non-root containers.[^1]

### DC-SEC-PRI-003 – Apply least-privilege capabilities and avoid dangerous caps

- **Description:** Drop all Linux capabilities by default (`cap_drop: ["ALL"]`) and add only those explicitly required; avoid `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, and similar powerful capabilities unless there is a strong, documented need.[^11][^2]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      cap_add:
        - SYS_ADMIN
        - NET_ADMIN
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      cap_drop:
        - ALL
      cap_add:
        - NET_BIND_SERVICE  # only if binding to <1024 is required
  ```
- **Severity (single-host):** High – abusive capabilities can enable filesystem and network manipulation on the host.
- **Severity (cloud/public):** High–Critical – allows powerful operations that may bypass other controls.
- **Cloud/public note:** Combine with seccomp/AppArmor/SELinux profiles where supported.[^2]

### DC-SEC-PRI-004 – Enable `no-new-privileges` for services

- **Description:** The `no_new_privileges` security option blocks processes from gaining additional privileges (e.g., via setuid binaries), even if they execute such binaries.[^12][^13]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      # no security_opt set
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      security_opt:
        - no-new-privileges:true
  ```
- **Severity (single-host):** Medium – hardens against some classes of local privilege escalation.
- **Severity (cloud/public):** High – more important in hostile multi-tenant or internet-exposed environments.[^12][^2]
- **Cloud/public note:** OWASP explicitly recommends enabling `no-new-privileges` as a defense-in-depth control.[^2]

***

## Volume Mounts (VOL)

### DC-SEC-VOL-001 – Avoid bind-mounting sensitive host directories

- **Description:** Directly mounting host directories such as `/`, `/etc`, `/root`, `/home`, or `/var/lib/docker` into containers strongly increases the impact of a compromise.[^3][^2]
- **Vulnerable pattern:**
  ```yaml
  services:
    debug:
      image: ubuntu:22.04
      volumes:
        - "/:/host"  # full host filesystem
  ```
- **Fixed pattern:**
  ```yaml
  services:
    debug:
      image: ubuntu:22.04
      # Use minimal, targeted mounts only when needed
      volumes:
        - "./data:/data:ro"  # restricted, read-only
  ```
- **Severity (single-host):** Critical – trivial path to full host data access from inside the container.
- **Severity (cloud/public):** Critical – same impact, often with more valuable data.
- **Cloud/public note:** Such mounts should be reserved for tightly controlled break-glass scenarios.

### DC-SEC-VOL-002 – Forbid mounting the Docker daemon socket into general-purpose containers

- **Description:** Mounting `/var/run/docker.sock` into a container gives that container root-equivalent control over the Docker daemon and thus the entire host.[^14][^5][^2]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      volumes:
        - "/var/run/docker.sock:/var/run/docker.sock"
  ```
- **Fixed pattern:**
  - Avoid mounting the socket entirely; use out-of-band automation on the host.
  - If absolutely necessary for a narrow use case, constrain the container image, user, and capabilities, and treat it as highly privileged.
- **Severity (single-host):** Critical – compromise of the container is equivalent to host root compromise.[^5][^2]
- **Severity (cloud/public):** Critical – often a direct path from application-layer compromise to full infrastructure control.
- **Cloud/public note:** OWASP explicitly warns against exposing the Docker daemon socket to containers.[^2]

### DC-SEC-VOL-003 – Use read-only mounts where write access is unnecessary

- **Description:** Configuration, code, and static assets should be mounted `:ro` to reduce the ability of a compromised container to tamper with host files.[^11][^2]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      volumes:
        - ./config:/app/config  # default rw
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      volumes:
        - ./config:/app/config:ro
  ```
- **Severity (single-host):** Medium – reduces persistence and supply-chain style tampering of configuration.
- **Severity (cloud/public):** Medium–High – helps protect shared host configuration and secrets.
- **Cloud/public note:** Combine with `read_only: true` and tmpfs for writable paths where feasible.[^13][^2]

### DC-SEC-VOL-004 – Use tmpfs for sensitive ephemeral data

- **Description:** Use `tmpfs` for paths holding sensitive ephemeral data (sessions, temporary secrets) to avoid persistence on host disk.[^13][^11]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      # /tmp uses container layer or bind-mounted disk
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      tmpfs:
        - /tmp:rw,noexec,nosuid
  ```
- **Severity (single-host):** Low–Medium – primarily protects against post-compromise forensic recovery and leakage from disk.
- **Severity (cloud/public):** Medium – stronger concern when images or volumes are reused across environments.
- **Cloud/public note:** Often combined with `read_only: true` for the container filesystem.[^13]

***

## Docker Socket and API Access (SOC)

### DC-SEC-SOC-001 – Restrict access to Docker daemon socket and group

- **Description:** Access to `/var/run/docker.sock` or membership in the `docker` group is equivalent to root access on the host.[^14][^5][^2]
- **Vulnerable pattern:**
  ```bash
  ls -l /var/run/docker.sock
  # srw-rw---- 1 root docker ... /var/run/docker.sock

  # docker group contains untrusted users
  getent group docker
  ```
- **Fixed pattern:**
  - Limit `docker` group membership to the single trusted user.
  - Avoid mounting the socket into containers (see DC-SEC-VOL-002).
- **Severity (single-host):** Critical – any local account or container with socket access can fully compromise the host.[^5][^2]
- **Severity (cloud/public):** Critical – same impact, with additional blast radius to production services.
- **Cloud/public note:** Docker socket should not be reachable from untrusted hosts, CI agents, or workloads.

### DC-SEC-SOC-002 – Do not expose the Docker daemon over unauthenticated TCP

- **Description:** Running the Docker daemon with `-H tcp://0.0.0.0:2375` or similar exposes an unauthenticated, often unencrypted API that grants full control over the host.[^2]
- **Vulnerable pattern (documented daemon args):**
  ```bash
  dockerd -H tcp://0.0.0.0:2375
  ```
- **Fixed pattern:**
  - Use the default local Unix socket only; or
  - If remote access is absolutely required, use TLS with client certificates and bind to a restricted address.
- **Severity (single-host):** High – in a home/office network, other hosts can take over Docker.
- **Severity (cloud/public):** Critical – direct, remote root compromise vector.
- **Cloud/public note:** OWASP explicitly warns against enabling Docker over TCP without strong authentication.[^2]

### DC-SEC-SOC-003 – Prefer rootless Docker where feasible

- **Description:** Rootless Docker runs the daemon and containers as an unprivileged user, reducing the impact of daemon or container compromise.[^2]
- **Vulnerable pattern:**
  - Only rootful Docker present, daemon runs as root with full host access.
- **Fixed pattern:**
  - Document and prefer rootless Docker for development and local workloads when possible.
- **Severity (single-host):** Medium – defense-in-depth against container escape.
- **Severity (cloud/public):** High – valuable mitigation in shared environments.
- **Cloud/public note:** Rootless mode aligns with least-privilege container runtime guidelines.

***

## Image Security (IMG)

### DC-SEC-IMG-001 – Avoid unpinned `latest` tags in production-like stacks

- **Description:** Using `:latest` allows upstream changes to alter behavior without review, increasing supply-chain risk.[^13][^3]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myorg/myapp:latest
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myorg/myapp:1.4.3
      # or
      # image: myorg/myapp@sha256:...
  ```
- **Severity (single-host):** Medium – unexpected upgrades can break automation or introduce vulnerable versions.
- **Severity (cloud/public):** High – critical for reproducibility and vulnerability management.
- **Cloud/public note:** Pinning by digest is preferred in regulated or highly sensitive environments.

### DC-SEC-IMG-002 – Use trusted base images and registries

- **Description:** Prefer official images or vendor-verified registries over random third-party images of unknown provenance.[^3]
- **Vulnerable pattern:**
  ```yaml
  services:
    db:
      image: randomuser/postgres-custom:latest
  ```
- **Fixed pattern:**
  ```yaml
  services:
    db:
      image: postgres:16-alpine  # official, minimal
  ```
- **Severity (single-host):** Medium – mitigates embedded malware or backdoors.
- **Severity (cloud/public):** High – untrusted images are a frequent source of supply-chain compromise.
- **Cloud/public note:** Integrate image signing and scanning into CI for cloud deployments.[^1][^3]

### DC-SEC-IMG-003 – Prefer minimal base images

- **Description:** Use minimal distributions (e.g., `alpine`, slim images) where possible to reduce attack surface and number of installed packages.[^13][^3]
- **Vulnerable pattern:**
  ```dockerfile
  FROM ubuntu:22.04
  RUN apt-get update && apt-get install -y curl vim netcat build-essential
  ```
- **Fixed pattern:**
  ```dockerfile
  FROM python:3.12-alpine
  # Install only what is strictly necessary
  RUN apk add --no-cache curl
  ```
- **Severity (single-host):** Low–Medium – reduces potential vulnerabilities and tools available to attackers.
- **Severity (cloud/public):** Medium–High – smaller attack surface and fewer CVEs.
- **Cloud/public note:** CIS and industry best practices recommend minimal images for production workloads.[^1][^3]

### DC-SEC-IMG-004 – Use multi-stage builds to exclude build tooling

- **Description:** Multi-stage builds keep compilers, package managers, and test tools out of the final runtime image, reducing size and attack surface.[^3][^13]
- **Vulnerable pattern:**
  ```dockerfile
  FROM node:22
  WORKDIR /app
  COPY package*.json ./
  RUN npm install
  COPY . .
  CMD ["npm", "start"]
  ```
- **Fixed pattern:**
  ```dockerfile
  FROM node:22 AS build
  WORKDIR /app
  COPY package*.json ./
  RUN npm install
  COPY . .
  RUN npm run build

  FROM node:22-alpine
  WORKDIR /app
  COPY --from=build /app/dist .
  CMD ["node", "server.js"]
  ```
- **Severity (single-host):** Low–Medium – reduces tooling available post-compromise.
- **Severity (cloud/public):** Medium – better aligns with hardened image guidelines.
- **Cloud/public note:** Multi-stage builds are a standard practice for production images.

***

## Container Restart and Resource Limits (RES)

### DC-SEC-RES-001 – Configure memory and CPU limits for services

- **Description:** Without limits, a runaway container can exhaust host resources and cause DoS; limits should be set via Compose or daemon options.[^15][^16][^2]
- **Vulnerable pattern:**
  ```yaml
  services:
    worker:
      image: cpu-heavy:latest
      # no resource limits
  ```
- **Fixed pattern (Compose v2-style or v3 with deploy semantics when supported):**
  ```yaml
  services:
    worker:
      image: cpu-heavy:latest
      deploy:
        resources:
          limits:
            cpus: '1.0'
            memory: 512M
  ```
- **Severity (single-host):** Medium–High – can freeze the workstation, causing data loss.
- **Severity (cloud/public):** High – can exhaust node resources in clusters, affecting multiple services.[^17][^15]
- **Cloud/public note:** In Swarm/Kubernetes, resource quotas are mandatory for production workloads.

### DC-SEC-RES-002 – Use cautious restart policies for untrusted or externally reachable services

- **Description:** `restart: always` can cause a compromised container to respawn indefinitely; restart policies should reflect trust level and failure modes.[^2]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      restart: always
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      restart: on-failure
  ```
- **Severity (single-host):** Medium – may hinder incident response by rapidly respawning malicious processes.
- **Severity (cloud/public):** Medium–High – particularly risky for internet-exposed services under active exploitation.
- **Cloud/public note:** Combine restart policies with monitoring and alerting.

### DC-SEC-RES-003 – Set `ulimits` for file descriptors and processes where appropriate

- **Description:** Reasonable `ulimits` prevent accidental or malicious exhaustion of file descriptors and processes inside containers.[^11][^2]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      # no ulimit constraints
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      ulimits:
        nofile:
          soft: 1024
          hard: 4096
        nproc: 512
  ```
- **Severity (single-host):** Medium – protects workstation stability during load spikes.
- **Severity (cloud/public):** Medium–High – reduces single-service impact on shared hosts.
- **Cloud/public note:** Ulimits are part of standard hardening guidance in container benchmarks.[^1][^2]

***

## Network Segmentation (SEG)

### DC-SEC-SEG-001 – Avoid relying solely on the default bridge network

- **Description:** By default, all services in a Compose project share a single network and can freely communicate by service name.[^18]
- **Vulnerable pattern:**
  ```yaml
  services:
    web:
      image: nginx:alpine
    worker:
      image: worker:latest
    db:
      image: postgres:16-alpine
  # all on project_default network
  ```
- **Fixed pattern:**
  ```yaml
  services:
    web:
      image: nginx:alpine
      networks: [frontend]
    worker:
      image: worker:latest
      networks: [backend]
    db:
      image: postgres:16-alpine
      networks: [backend]

  networks:
    frontend:
    backend:
  ```
- **Severity (single-host):** Medium – reduces lateral movement between unrelated services.
- **Severity (cloud/public):** High – especially important when mixing internet-exposed and internal services.[^18]
- **Cloud/public note:** Use dedicated networks to strictly control which services can talk to each other.

### DC-SEC-SEG-002 – Place databases and internal services on non-public networks only

- **Description:** Databases and internal-only services should reside exclusively on non-public or `internal` networks with no published ports.[^19][^18]
- **Vulnerable pattern:**
  ```yaml
  services:
    db:
      image: postgres:16-alpine
      ports:
        - "127.0.0.1:5432:5432"
      # reachable from host and all other containers
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      networks: [internal]
    db:
      image: postgres:16-alpine
      networks: [internal]

  networks:
    internal:
      internal: true
  ```
- **Severity (single-host):** Medium – protects data from other local services and inadvertent host access.
- **Severity (cloud/public):** High – network isolation is essential for databases in production.[^19][^18]
- **Cloud/public note:** Combine with security groups / firewall rules in cloud environments.

### DC-SEC-SEG-003 – Use `internal: true` networks to block internet access for isolated services

- **Description:** `internal: true` prevents containers on that network from accessing external hosts, ideal for databases or internal-only backends.[^18][^19]
- **Vulnerable pattern:**
  ```yaml
  networks:
    backend:
      driver: bridge
      # default: outbound internet allowed via NAT
  ```
- **Fixed pattern:**
  ```yaml
  networks:
    backend:
      driver: bridge
      internal: true
  ```
- **Severity (single-host):** Medium – limits data exfiltration paths if a backend service is compromised.
- **Severity (cloud/public):** High – strong control preventing compromised internal services from calling external C2 endpoints.
- **Cloud/public note:** Be aware of DNS timeout behavior when using `internal: true` and failing lookups.[^20][^19]

***

## Logging and Audit (LOG)

### DC-SEC-LOG-001 – Configure log rotation per service

- **Description:** Docker's default JSON/file logging can grow without bound; use `logging` options like `max-size` and `max-file` in Compose.[^21][^22][^23]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      # no logging options
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      logging:
        driver: "json-file"
        options:
          max-size: "10m"
          max-file: "5"
  ```
- **Severity (single-host):** Medium – prevents logs from consuming all disk space and destabilizing the system.
- **Severity (cloud/public):** Medium – similar impact; may also increase cloud storage costs.
- **Cloud/public note:** Centralized logging may supplement but not replace local rotation.

### DC-SEC-LOG-002 – Avoid logging sensitive data

- **Description:** Applications should avoid logging secrets (passwords, tokens, Authorization headers) to stdout/stderr, which end up in container logs.[^3][^2]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      environment:
        - DEBUG_SQL=true  # logs full connection strings
  ```
- **Fixed pattern:**
  - Disable verbose logging of secrets in production-like profiles.
  - Mask or omit sensitive fields at the application layer.
- **Severity (single-host):** Medium – logs are commonly inspected and may be backed up or shared.
- **Severity (cloud/public):** High – logs may transit third-party systems and long-term archives.
- **Cloud/public note:** Ensure log aggregation platforms are scoped and access-controlled for sensitive data.

### DC-SEC-LOG-003 – Use appropriate logging drivers for the environment

- **Description:** Choose a logging driver (`json-file`, `local`, or remote drivers) appropriate for local vs cloud; document the choice in Compose.[^23]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      # implicit default, no documentation
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      logging:
        driver: "local"
        options:
          max-size: "10m"
          max-file: "3"
  ```
- **Severity (single-host):** Low – primarily documentation and operational clarity.
- **Severity (cloud/public):** Medium – incorrect driver may cause log loss or unexpected local retention.
- **Cloud/public note:** Use remote drivers only over secure channels with appropriate authentication.

***

## Health Checks and Dependency Management (HLT)

### DC-SEC-HLT-001 – Define health checks for critical services

- **Description:** Use `healthcheck` in Compose or Dockerfile so that the orchestrator can detect when a service is up but unhealthy.[^13]
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      # no healthcheck
  ```
- **Fixed pattern:**
  ```yaml
  services:
    app:
      image: myapp:latest
      healthcheck:
        test: ["CMD", "curl", "-f", "http://localhost:8080/health"]
        interval: 30s
        timeout: 10s
        retries: 3
  ```
- **Severity (single-host):** Low–Medium – primarily operational reliability; avoids confusion during incident response.
- **Severity (cloud/public):** Medium – enabling automated recovery and traffic steering.
- **Cloud/public note:** In orchestrated environments, health checks feed directly into load balancer and restart decisions.

### DC-SEC-HLT-002 – Use `depends_on` with health conditions where supported

- **Description:** `depends_on` with health conditions (Compose v2.4) ensures dependent services wait for upstreams to be healthy rather than merely started.
- **Vulnerable pattern:**
  ```yaml
  services:
    app:
      depends_on:
        - db  # start order only
  ```
- **Fixed pattern (Compose v2.4 syntax):**
  ```yaml
  services:
    db:
      image: postgres:16-alpine
      healthcheck:
        test: ["CMD", "pg_isready", "-U", "postgres"]
        interval: 10s
        retries: 5

    app:
      image: myapp:latest
      depends_on:
        db:
          condition: service_healthy
  ```
- **Severity (single-host):** Low – reduces fragile startup behavior and spurious errors.
- **Severity (cloud/public):** Medium – improves resilience under restart/rolling deployment scenarios.
- **Cloud/public note:** In Swarm/Kubernetes, equivalent readiness and liveness probes should be used.

***

## What NOT to Report for Single-Host 127.0.0.1-Bound Deployments

The following issues should **not** be treated as High or Critical severity in the specific context of a single-user Linux workstation with all Compose services bound to `127.0.0.1` and no intentional external ingress:

- **Lack of TLS between containers on the same Docker network:** The default bridge network is effectively equivalent to a trusted loopback segment between containers; encrypting every hop is generally unnecessary in this context.
- **Plain HTTP on localhost-only ports:** For services bound to `127.0.0.1` with no browser access from other users, lack of HTTPS is usually Low severity; focus instead on authentication and CSRF protections.
- **Absence of centralized log aggregation:** For a single workstation, local `json-file` or `local` logging with rotation is sufficient; lack of external SIEM or log shipping should not be flagged as High.
- **Use of non-minimal base images for purely local tooling:** While minimal images are preferable, using full distributions for convenience in local-only automation can be treated as Low unless combined with other high-risk patterns.
- **No container image signing or SBOMs:** Desirable for cloud production but typically Low priority for a local-only lab stack; still worth noting as Info.

The audit tool should adjust severity **upwards** if any of the following are detected:

- Host ports bound to anything other than `127.0.0.1`.
- Evidence that the host is internet-accessible (e.g., configuration comments or profiles for cloud deployment).
- Multiple user accounts on the host or shared workstation usage.

***

## Summary Table of Rules

| Rule ID | Title | Severity (Single-Host) | Severity (Cloud/Public) |
|---------|-------|------------------------|--------------------------|
| DC-SEC-NET-001 | Enforce localhost-only host bindings for internal services | High | Critical |
| DC-SEC-NET-002 | Avoid ambiguous short port syntax without IP | Medium | High |
| DC-SEC-NET-003 | Document intentional 0.0.0.0 bindings | Low | High |
| DC-SEC-NET-004 | Ensure Docker does not bypass host firewall policy | Medium | High |
| DC-SEC-SEC-001 | Prohibit hardcoded secrets in Compose environment blocks | High | High |
| DC-SEC-SEC-002 | Protect `.env` files (permissions and VCS hygiene) | Medium | Critical |
| DC-SEC-SEC-003 | Avoid world-readable `env_file` and secret mounts | Low-Medium | Medium-High |
| DC-SEC-SEC-004 | Prefer dedicated secret mechanisms for highly sensitive material | Medium | High |
| DC-SEC-SEC-005 | Treat Docker environment variables as inspectable | High | Critical |
| DC-SEC-PRI-001 | Disallow `privileged: true` containers | Critical | Critical |
| DC-SEC-PRI-002 | Run services as non-root inside containers | High | High |
| DC-SEC-PRI-003 | Apply least-privilege capabilities and avoid dangerous caps | High | High-Critical |
| DC-SEC-PRI-004 | Enable `no-new-privileges` for services | Medium | High |
| DC-SEC-VOL-001 | Avoid bind-mounting sensitive host directories | Critical | Critical |
| DC-SEC-VOL-002 | Forbid mounting the Docker daemon socket into general-purpose containers | Critical | Critical |
| DC-SEC-VOL-003 | Use read-only mounts where write access is unnecessary | Medium | Medium-High |
| DC-SEC-VOL-004 | Use tmpfs for sensitive ephemeral data | Low-Medium | Medium |
| DC-SEC-SOC-001 | Restrict access to Docker daemon socket and group | Critical | Critical |
| DC-SEC-SOC-002 | Do not expose the Docker daemon over unauthenticated TCP | High | Critical |
| DC-SEC-SOC-003 | Prefer rootless Docker where feasible | Medium | High |
| DC-SEC-IMG-001 | Avoid unpinned `latest` tags in production-like stacks | Medium | High |
| DC-SEC-IMG-002 | Use trusted base images and registries | Medium | High |
| DC-SEC-IMG-003 | Prefer minimal base images | Low-Medium | Medium-High |
| DC-SEC-IMG-004 | Use multi-stage builds to exclude build tooling | Low-Medium | Medium |
| DC-SEC-RES-001 | Configure memory and CPU limits for services | Medium-High | High |
| DC-SEC-RES-002 | Use cautious restart policies for untrusted services | Medium | Medium-High |
| DC-SEC-RES-003 | Set `ulimits` for file descriptors and processes | Medium | Medium-High |
| DC-SEC-SEG-001 | Avoid relying solely on the default bridge network | Medium | High |
| DC-SEC-SEG-002 | Place databases and internal services on non-public networks only | Medium | High |
| DC-SEC-SEG-003 | Use `internal: true` networks to block internet access | Medium | High |
| DC-SEC-LOG-001 | Configure log rotation per service | Medium | Medium |
| DC-SEC-LOG-002 | Avoid logging sensitive data | Medium | High |
| DC-SEC-LOG-003 | Use appropriate logging drivers for the environment | Low | Medium |
| DC-SEC-HLT-001 | Define health checks for critical services | Low-Medium | Medium |
| DC-SEC-HLT-002 | Use `depends_on` with health conditions where supported | Low | Medium |

***

## Sources

- OWASP Docker Security Cheat Sheet – Docker security best practices including socket exposure, user configuration, capability limits, logging, and resource limits.[^11][^2]
- CIS Docker Benchmark – Comprehensive benchmark for securing Docker hosts and containers, including non-root containers, resource limits, and image hardening.[^1]
- Docker Compose security best practices – Example Compose configurations using `no-new-privileges`, `cap_drop`, read-only filesystems, and internal networks.[^13]
- Docker networking documentation and tutorials – Behavior of default networks, custom networks, and `internal: true` isolation.[^19][^18]
- Articles and Q&A on Docker and UFW/iptables – How Docker bypasses UFW, and how to enforce firewall policy via `DOCKER-USER`.[^6][^7]
- Docker logging driver documentation and examples – `json-file`/`local` drivers and `max-size` / `max-file` options.[^22][^21][^23]
- Docker and container security best-practice guides – Image hardening, minimal base images, multi-stage builds, and resource constraints.[^3]
- Discussions of Docker secrets vs environment variables – Advantages of secret files and external managers over env-based secrets.[^9][^8]
- Analyses of Docker socket exposure – Demonstrating that socket access equals root on host.[^14][^5]

## Rule Checklist — Did you check all of these?

Before finalizing the report, verify each rule was considered:

| Rule-ID | Topic | Checked? |
|---|---|---|
| DC-SEC-NET-001 | Localhost-only host bindings | ☐ |
| DC-SEC-NET-002 | Avoid ambiguous short port syntax | ☐ |
| DC-SEC-NET-003 | Document intentional 0.0.0.0 bindings | ☐ |
| DC-SEC-NET-004 | Docker bypassing host firewall | ☐ |
| DC-SEC-SEC-001 | No hardcoded secrets in environment | ☐ |
| DC-SEC-SEC-002 | .env file permissions and VCS hygiene | ☐ |
| DC-SEC-SEC-003 | No world-readable env_file/secret mounts | ☐ |
| DC-SEC-SEC-004 | Prefer dedicated secret mechanisms | ☐ |
| DC-SEC-SEC-005 | Docker env vars are inspectable | ☐ |
| DC-SEC-PRI-001 | No privileged: true | ☐ |
| DC-SEC-PRI-002 | Run as non-root inside containers | ☐ |
| DC-SEC-PRI-003 | Least-privilege capabilities | ☐ |
| DC-SEC-PRI-004 | Enable no-new-privileges | ☐ |
| DC-SEC-VOL-001 | No sensitive host directory mounts | ☐ |
| DC-SEC-VOL-002 | No Docker daemon socket mount | ☐ |
| DC-SEC-VOL-003 | Read-only mounts where possible | ☐ |
| DC-SEC-VOL-004 | tmpfs for sensitive ephemeral data | ☐ |
| DC-SEC-SOC-001 | Restrict Docker daemon socket access | ☐ |
| DC-SEC-SOC-002 | No unauthenticated TCP daemon exposure | ☐ |
| DC-SEC-SOC-003 | Prefer rootless Docker | ☐ |
| DC-SEC-IMG-001 | No unpinned latest tags | ☐ |
| DC-SEC-IMG-002 | Trusted base images and registries | ☐ |
| DC-SEC-IMG-003 | Minimal base images | ☐ |
| DC-SEC-IMG-004 | Multi-stage builds | ☐ |
| DC-SEC-RES-001 | Memory and CPU limits | ☐ |
| DC-SEC-RES-002 | Cautious restart policies | ☐ |
| DC-SEC-RES-003 | ulimits for fd and processes | ☐ |
| DC-SEC-SEG-001 | Avoid default bridge network only | ☐ |
| DC-SEC-SEG-002 | Internal services on non-public networks | ☐ |
| DC-SEC-SEG-003 | internal: true to block internet | ☐ |
| DC-SEC-LOG-001 | Log rotation per service | ☐ |
| DC-SEC-LOG-002 | No sensitive data in logs | ☐ |
| DC-SEC-LOG-003 | Appropriate logging drivers | ☐ |
| DC-SEC-HLT-001 | Health checks for critical services | ☐ |
| DC-SEC-HLT-002 | depends_on with health conditions | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
