# Home Assistant Custom Integration & Script Security Reference

This document is a **security reference** for:
- Home Assistant (HA) custom integrations (custom_components)
- Python scripts and tools that talk to HA via REST API, WebSocket API, or SSH
- HA automations that invoke shell commands or python_script

It is written as a set of **normative requirements** ("MUST/SHOULD/MAY") plus **audit rules** (what bad patterns look like, how to detect them, and how to fix/mitigate them).

## Overview

### Threat Model

Threat model assumptions:
- Single primary HA user/admin on a trusted home LAN.
- HA Core runs on HAOS or in Docker, with Docker-based add-ons.
- No direct WAN exposure; Nabu Casa or a reverse proxy is the primary exception.
- LAN clients are mostly trusted, but **compromise of one LAN host or add-on** is in scope.

What this means:
- Many classic multi-tenant web app issues (CSRF, rate limiting, multi-user authz) are less critical.
- Secrets and tokens in HA often grant **full local admin control**; treat token theft as full HA compromise.
- Add-ons and custom components run with HA's privileges inside containers; filesystem and network boundaries are important.

When severity is elevated:
- When HA or an add-on is exposed to the internet (via port-forwarding or misconfigured reverse proxy).
- When long-lived tokens or SSH keys grant access to other critical infrastructure (NAS, hypervisor, routers).
- When automations or scripts execute shell commands on the host or other LAN systems.

---

### HA-INT-TOKEN-001: Do Not Hardcode HA Long-Lived Access Tokens

Severity: **High** (if token is in version control or shared scripts) / **Medium** (if only in local untracked files)

Home Assistant long-lived access tokens are equivalent to passwords for the associated user account.

Required:
- MUST NOT hardcode HA long-lived tokens in source code, custom components, scripts, or add-on configs.
- MUST load tokens from secure configuration sources such as `secrets.yaml`, environment variables, or HA add-on secrets.
- SHOULD scope tokens to the minimum necessary user account (avoid using the owner/supervisor account for automation-only tasks).

Insecure patterns:
- `HA_TOKEN = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9..."`
- `headers = {"Authorization": "Bearer eyJ0eXAiOiJK..."}`
- JSON or YAML files in the repo containing `long_lived_access_token` fields.

Fix:
```python
import os

ha_token = os.environ["HA_TOKEN"]
headers = {"Authorization": f"Bearer {ha_token}"}
```
Or in HA configuration:
```yaml
rest_command:
  my_secure_call:
    url: "https://homeassistant.example.com/api/..."
    headers:
      Authorization: "Bearer !secret ha_rest_token"
```

Detection hints:
- Search for `"Bearer ` string literals.
- Search for `long_lived_access_token` in YAML, JSON, or Python.

Rationale: LLATs are equivalent to passwords. Token exposure grants full HA API access.

---

### HA-INT-API-002: Secure REST API Calls and Authentication Headers

Severity: **Medium** (local LAN only) / **High** (if exposed beyond LAN or via reverse proxy)

Required:
- MUST use the `Authorization: Bearer <token>` header for authentication; MUST NOT pass tokens in query parameters or request bodies unless absolutely unavoidable.
- MUST use HTTPS/TLS for any HA API call that transits untrusted networks (internet, guest Wi-Fi, VPNs, or cloud-hosted scripts).
- SHOULD pin `verify=True` (default) for TLS verification; MUST NOT disable certificate verification (`verify=False`) for production deployments.

Insecure patterns:
- `requests.get("http://homeassistant.example.com:8123/api/...", headers={"Authorization": "Bearer ..."})` used from cloud-hosted or remote scripts.
- `requests.get(f"https://ha.example.com/api/...&token={token}")` where the token is in the URL.
- `requests.post(..., verify=False)` without strong, documented justification.

Fix:
```python
import os
import requests

base_url = os.environ.get("HA_BASE_URL", "http://homeassistant.local:8123")
token = os.environ["HA_TOKEN"]

resp = requests.get(
    f"{base_url}/api/states",
    headers={"Authorization": f"Bearer {token}"},
    timeout=10,
)
resp.raise_for_status()
```

Detection hints:
- `rg -n "/api/"` in Python and YAML files.
- `rg -n "verify=False"` in Python requests code.
- URLs containing `/api/` with `?token=` or `access_token=`.

Rationale: Tokens in URLs leak via server logs, browser history, and referrer headers. TLS is required when crossing untrusted networks.

---

### HA-INT-WEBHOOK-003: Treat HA Webhooks as Unauthenticated Entry Points

Severity: **Medium** (local-only) / **High** (if HA reachable from WAN)

Home Assistant webhook triggers (`automation.trigger` via `/api/webhook/<id>`) are **unauthenticated by design**; anyone who can reach the URL and guess/obtain the ID can trigger the automation.

Required:
- MUST assume that webhook URLs can be triggered by any host that can reach HA's HTTP interface.
- MUST NOT put sensitive actions (e.g., unlocking doors, disarming alarms, opening garage doors) directly behind a single webhook without additional checks.
- SHOULD implement extra authentication or validation in the automation (shared secret in payload, IP allowlist, rate limiting via conditions).

Insecure patterns:
- Automation that disarms an alarm panel whenever a webhook fires, with no additional conditions.
- Webhook IDs checked into version control, wiki pages, or shared chat logs.

Fix:
```yaml
trigger:
  - platform: webhook
    webhook_id: my_incoming_event
condition:
  - condition: template
    value_template: "{{ trigger.json.secret == states('input_text.webhook_secret') }}"
action:
  - service: light.turn_on
    target:
      entity_id: light.secure_light
```

Detection hints:
- `rg -n "platform: webhook"` in configuration.yaml and automations/
- Search for `webhook_id:` and review actions/conditions.

Rationale: Webhook IDs are guessable/discoverable. Sensitive actions require additional authentication layers.

---

### HA-INT-FS-004: Understand Custom Component File Permissions

Severity: **Medium** (for secrets leakage) / **Low** (for non-sensitive code-only files)

The `custom_components/` directory is typically world-readable inside the container or host filesystem; any process with access to the HA config directory can read these files.

Required:
- MUST NOT store secrets (tokens, passwords, private keys) in `custom_components/` Python files or static assets.
- MUST keep secrets in `secrets.yaml` or dedicated credential files with restrictive permissions.
- SHOULD verify file permissions on the HA config directory and ensure other local users or containers cannot freely read it.

Insecure patterns:
- `custom_components/my_integration/const.py` containing `API_KEY = "sk_live_..."`.
- Embedding private keys or SSH keys as string literals in custom component code.

Fix:
- Move sensitive values into `secrets.yaml` or HA's config entry storage.
- Regenerate any long-lived tokens or keys that were previously exposed.

Detection hints:
- Search `custom_components/` for `password`, `token`, `api_key`, `secret`, `PRIVATE KEY`.

Rationale: World-readable custom component files are accessible to any process on the host.

---

### HA-INT-DATA-005: Use hass.data Only for Non-Sensitive, In-Memory State

Severity: **Low** (for local single-user deployments) / **Medium** (if extensions expose hass.data over APIs)

`hass.data` is a global dict used by integrations to share runtime state within HA.

Required:
- MUST NOT store long-lived secrets, tokens, or passwords in `hass.data` beyond what is needed for active connections.
- SHOULD treat `hass.data` as ephemeral in-memory state for connections, caches, and small objects.
- SHOULD clear sensitive entries on unload or when integration is removed.

Insecure patterns:
- `hass.data[DOMAIN]["token"] = "eyJ0eXAiOiJK..."` where the token is never rotated or cleared.
- Storing full credential objects in `hass.data` that are also logged or dumped for debugging.

Fix:
- Move long-term credential storage into config entries; keep only short-lived tokens in memory.
- Ensure unload handlers clean up sensitive `hass.data` entries.

Detection hints:
- Search for `hass.data` usage in custom components.
- Inspect what keys and values are stored, especially under `"token"`, `"password"`, or `"secret"` keys.

Rationale: `hass.data` is accessible to any code running within HA's process. Secrets stored there may leak via logs or debugging interfaces.

---

### HA-INT-CONFIG-006: Store Credentials in Config Entries or secrets.yaml, Not Plaintext Config

Severity: **High** (if committed to version control or shared backups)

HA config entries (`hass.config_entries`) provide structured, internal storage for integration configuration, including sensitive fields.

Required:
- MUST store credentials (API keys, usernames/passwords, tokens) in config entries or `secrets.yaml`, not in plain `configuration.yaml` without indirection.
- SHOULD mark sensitive fields in config flows so that they are masked in the UI and not logged.

Insecure patterns:
```yaml
my_custom_integration:
  username: admin
  password: supersecret
```
- Custom integrations that parse YAML config directly and log full config dicts.

Fix:
- Implement a config flow for the integration and migrate credentials into config entries.
- Use `!secret` for static YAML-based config.

Detection hints:
- Search YAML for `username:`/`password:` without `!secret`.
- In Python, look for `entry.data` vs. manual parsing of sensitive YAML fields.

Rationale: Plaintext credentials in config files leak via Git, screenshots, and backups.

---

### HA-INT-PORT-007: Restrict HA Add-on Port Exposure

Severity: **Medium** (LAN-only) / **High** (if ports exposed to WAN)

HA add-ons often run additional services (MQTT brokers, databases, dashboards) with their own ports.

Required:
- MUST understand which ports are bound to localhost/HA-only vs. exposed to the LAN or WAN.
- SHOULD avoid exposing admin interfaces (e.g., databases, MQTT management UIs) directly to the LAN without authentication.
- MUST require authentication for add-on services if exposed beyond the HA host itself.

Insecure patterns:
- Add-on configuration exposing ports like `1883`, `9000`, `3306`, or `5432` to `0.0.0.0` with weak or default credentials.
- Docker-run add-on containers with `-p 1883:1883` and open MQTT broker.

Fix:
- Change bindings to localhost-only where possible.
- Add authentication and TLS for services exposed to the LAN or WAN.
- Remove unnecessary port mappings from add-ons.

Detection hints:
- Review `addon` configuration, `docker-compose.yml`, or Supervisor add-on configs for `ports:` sections.
- Use `netstat` or `ss` on the host to see listening ports and their bind addresses.

Rationale: Exposed admin interfaces with weak credentials are a primary attack vector.

---

### HA-INT-SHELL-008: Avoid Shell Injection in shell_command Automations

Severity: **High** (commands run on HA host or powerful containers)

The `shell_command:` integration executes commands on the HA host or container; any untrusted data interpolated into these commands can lead to shell injection.

Required:
- MUST NOT pass user-controlled or external input directly into `shell_command` strings without strict validation or escaping.
- SHOULD keep `shell_command` definitions static or parametrized with safe, bounded values (e.g., pre-defined choices).
- MUST treat any `shell_command` that includes templated variables as potentially dangerous and review carefully.

Insecure patterns:
```yaml
shell_command:
  run_user_cmd: "bash -c '{{ trigger.to_state.state }}'"
```
- Passing arbitrary entity states or event data into shell commands.

Fix:
```yaml
shell_command:
  restart_service: "systemctl restart {{ service_name }}"
```
With a condition ensuring `service_name` is from a small, fixed set.

Detection hints:
- Search for `shell_command:` in `configuration.yaml` and split YAML files.
- Look for Jinja2 templates (`{{ ... }}`) inside shell commands.

Rationale: Shell command injection can give an attacker full control of the HA host.

---

### HA-INT-PYSCRIPT-009: Understand Limitations of python_script Sandbox

Severity: **Medium** (false sense of security, potential misuse)

The `python_script:` integration in HA runs small Python snippets with a limited API, but it does **not** provide a strong security sandbox against the HA core process.

Required:
- MUST NOT assume `python_script` code is isolated from HA; it runs with the same privileges as HA.
- SHOULD prefer full custom integrations or add-ons for complex or security-sensitive logic where dependencies and permissions can be better controlled.
- MUST avoid patterns that try to escape the sandbox via undocumented APIs or introspection.

Insecure patterns:
- Treating `python_script` as untrusted code execution environment.
- Using introspection or hacks to import arbitrary modules or access HA internals.

Fix:
- Refactor complex `python_script` usage into a proper custom integration or add-on with explicit dependencies and security review.

Detection hints:
- Review `python_scripts/` directory for complex scripts or attempts to bypass documented limitations.

Rationale: The `python_script` sandbox is not a security boundary; it only limits the available API surface.

---

### HA-INT-EVENT-010: Avoid Sensitive Data in Event Bus Payloads

Severity: **Medium** (LAN-only) / **High** (if events are bridged/logged externally)

Home Assistant's event bus is often logged, exposed via WebSocket API, and consumed by dashboards and third-party tools.

Required:
- MUST avoid putting secrets (tokens, passwords, access URLs) into event payloads.
- SHOULD treat events as potentially observable by any client with access to HA's WebSocket or long-lived dashboards.
- SHOULD minimize personal data and sensitive metadata in custom events.

Insecure patterns:
- `hass.bus.fire("custom_webhook_received", {"token": "eyJ0eXAiOiJK..."})`
- Events that include full URLs with embedded credentials or long-lived tokens.

Fix:
- Remove secrets or replace them with opaque identifiers.
- If necessary, store sensitive data in secure config or memory and refer to it indirectly in events.

Detection hints:
- Search for `hass.bus.fire` in custom components.
- Inspect event payloads in the HA Developer Tools → Events tab during runtime.

Rationale: Event bus payloads may be logged, forwarded to dashboards, or exposed via WebSocket API to any connected client.

---

## What NOT to Report

- Standard HA config structure without secrets (no finding if there are no credentials)
- `hass.data` usage for non-sensitive objects (coordinators, device lists, connection clients)
- Webhooks used for non-sensitive, idempotent actions (e.g. toggle a light) with no extra conditions — only flag if action is security-sensitive (unlock, disarm, etc.)
- `python_script` for simple, trusted glue logic

---

## Sources

- Home Assistant Developer Docs — config entries: https://developers.home-assistant.io/docs/config_entries_index/
- Home Assistant Developer Docs — integration security: https://developers.home-assistant.io/docs/integration_quality_scale_index/
- Home Assistant webhook documentation: https://www.home-assistant.io/docs/automation/trigger/#webhook-trigger
- Home Assistant shell_command integration: https://www.home-assistant.io/integrations/shell_command/
- Home Assistant python_script integration: https://www.home-assistant.io/integrations/python_script/
- OWASP Command Injection: https://cheatsheetseries.owasp.org/cheatsheets/Command_Injection_Prevention_Cheat_Sheet.html

---

## Rule Checklist

| Rule ID | Title | Checked? |
|---|---|---|
| HA-INT-TOKEN-001 | Do Not Hardcode HA Long-Lived Access Tokens | ☐ |
| HA-INT-API-002 | Secure REST API Calls and Authentication Headers | ☐ |
| HA-INT-WEBHOOK-003 | Treat HA Webhooks as Unauthenticated Entry Points | ☐ |
| HA-INT-FS-004 | Understand Custom Component File Permissions | ☐ |
| HA-INT-DATA-005 | Use hass.data Only for Non-Sensitive, In-Memory State | ☐ |
| HA-INT-CONFIG-006 | Store Credentials in Config Entries or secrets.yaml, Not Plaintext Config | ☐ |
| HA-INT-PORT-007 | Restrict HA Add-on Port Exposure | ☐ |
| HA-INT-SHELL-008 | Avoid Shell Injection in shell_command Automations | ☐ |
| HA-INT-PYSCRIPT-009 | Understand Limitations of python_script Sandbox | ☐ |
| HA-INT-EVENT-010 | Avoid Sensitive Data in Event Bus Payloads | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
