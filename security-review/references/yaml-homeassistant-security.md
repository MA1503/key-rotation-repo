# YAML Usage Security Reference for Home Assistant OS

## Overview

This document is a security reference for YAML usage in Home Assistant OS (HAOS) configurations, automations, add-ons, and related Python tooling that parses/generates YAML.

Out of scope: Core HAOS engine YAML parsing (uses safe loaders), web server security, add-on container isolation.

### Threat Model

```
Deployment: Single-user Home Assistant OS on local LAN
Trust boundary: Local user/admin with full config access
Network exposure: Local-only (no direct internet exposure)
Severity calibration: YAML risks are mostly Medium for single-user;
  they escalate to High when configs are shared (Git, forums, backups)
  or when third-party YAML (blueprints, HACS packages) is processed
```

### Severity Calibration

| Risk Vector | HAOS Severity | Reason |
|---|---|---|
| yaml.load() in custom Python tooling | Medium → High | Add-ons/custom components may parse untrusted blueprints/backups with unsafe loaders |
| Hardcoded secrets in YAML | Medium | Git sharing, screenshots, backups leak plaintext creds despite local-only access |
| !secret misusage | Low → Medium | Runtime failures; false sense of security (secrets.yaml is still plaintext) |
| Jinja2 templates in automations | Low → Medium | DoS via complex templates; rare RCE if blueprints accept raw template input |
| YAML anchors/aliases | Low | Billion Laughs possible but unlikely in config-sized files |
| !include path traversal | Low | HAOS restricts to /config; custom tools may not |
| World-readable secrets.yaml | Medium | Other local containers/services can read /config |
| LLATs (Long-Lived Access Tokens) inline | Medium | Same as secrets; tokens grant full HA API access |

YAML risks escalate when:
- Processing YAML from third-party sources (HACS, blueprints, GitHub packages)
- Sharing configs via Git repos, screenshots, or support forums
- Custom tooling processing YAML (CLI backup tools, config validators)

---

### YAML-HA-DESERIALIZATION-001: Unsafe yaml.load() Usage

Severity: **High** (untrusted YAML sources) / **Medium** (local configs)

Required:
- MUST use `yaml.safe_load()` for YAML from blueprints, backups, HACS packages, or any non-owner-controlled source.
- MUST use `yaml.safe_load_all()` for multi-document streams.
- SHOULD document explicit FullLoader usage for trusted local admin YAML only.

Insecure patterns:
- `yaml.load(f.read())` on downloaded blueprints/add-on configs
- `Loader=yaml.FullLoader` in production code
- Network payloads (MQTT, HTTP) fed directly to `yaml.load()`

Fix:
```python
import yaml

with open("blueprint.yaml") as f:
    cfg = yaml.safe_load(f)  # Only basic types, no RCE
```

Detection hints:
- `rg -n "yaml\.load\("`
- `rg -n "Loader=(FullLoader|Loader|UnsafeLoader)"`
- Custom components parsing user-supplied YAML paths

Rationale: PyYAML load() allows arbitrary object construction (RCE); safe_load() restricts to basic types. HAOS custom tooling often processes community blueprints.

---

### YAML-HA-SECRETS-001: Hardcoded Credentials in YAML

Severity: **Medium** (single-user) / **High** (shared Git repos)

Required:
- MUST move ALL passwords/API keys/tokens to secrets.yaml.
- MUST reference via `!secret variablename` everywhere.
- SHOULD exclude secret-containing YAML from Git commits/screenshots.

Insecure patterns:
```yaml
password: "mypassword123"  # in configuration.yaml
Authorization: "Bearer eyJ..."  # inline in REST configs
```
- API keys in automation payloads

Fix:
```yaml
# secrets.yaml
mqtt_password: "mypassword123"
ha_api_token: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."

# configuration.yaml
mqtt:
  password: !secret mqtt_password
rest:
  headers:
    Authorization: !secret ha_api_token
```

Detection hints:
- `rg -n "(password|token|api_key|secret)=[^!]"` (no `!secret`)
- `rg -n "Bearer\s+eyJ|ghp_|sk-"`
- Values matching JWT/base64 patterns (>40 chars alphanumeric)

Rationale: Plaintext secrets leak via Git history, screenshots, backup shares. `!secret` centralizes + reduces copy-paste accidents.

---

### YAML-HA-SECRETS-002: secrets.yaml and !secret Misusage

Severity: **Medium**

Required:
- `secrets.yaml` MUST be in `/config/` directory.
- Secret names MUST NOT leak values (`db_password: "123456"` → `db_password`).
- All inline secrets MUST be migrated (no duplication).

Insecure patterns:
- `!secret missing_key_name` (runtime failure)
- `secrets.yaml` committed to Git
- Keynames revealing values: `wifi_password_is_123456: "123456"`

Fix:
```yaml
# GOOD: neutral names, centralized
secrets.yaml:
  wifi_psk: "12345678"
  ha_llat_appdaemon: "Bearer eyJ..."

# configuration.yaml
wifi:
  psk: !secret wifi_psk
```

Detection hints:
- `rg -n "\!secret\s+[a-z_]+_password_is_|password:\s*[0-9]"`
- `git log -- secrets.yaml` (check commit history)
- HA logs for "Unknown secret" errors

Rationale: secrets.yaml is plaintext (not encrypted); wrong assumptions lead to leakage. Centralization reduces copy-paste errors.

---

### YAML-HA-TEMPLATING-001: Jinja2 Template Injection in Automations

Severity: **Medium** (DoS) / **Low** (RCE unlikely in single-user)

Required:
- User input (`input_text`, `!input` in blueprints) → data variables only.
- Fixed templates containing `{{ user_var }}` (template is trusted).
- Blueprint `!input` must not accept raw template fragments.

Insecure patterns:
- `message: "{{ states('input_text.user_template') }}"` (evaluates user input as code)
- Blueprint accepting arbitrary Jinja2 snippets
- `{{ payload }}` where payload contains untrusted templates

Fix:
```yaml
automation:
  - trigger:
      platform: state
      entity_id: input_text.user_message
    action:
      - variables:
          safe_message: "{{ states('input_text.user_message') | truncate(200) }}"
      - service: notify
        data:
          message: "User said: {{ safe_message }}"  # Fixed template
```

Detection hints:
- `rg -n "{{ states\('input_text|payload)[^']* }}"` (dynamic templates)
- Blueprint `!input` fields documented as "raw template"
- `{{.*input_text.*}}` nested deeply

Rationale: Jinja2 treats `{{ user_input }}` as executable code. Single-user limits impact, but complex templates cause DoS.

---

### YAML-HA-STRUCTURE-001: Anchor/Alias Abuse (Billion Laughs)

Severity: **Low** (config files rarely huge)

Required:
- Custom YAML parsers MUST limit file size (<1MB), anchor count (<1000).
- HAOS core already limits parsing depth.
- SHOULD reject deeply recursive alias structures.

Insecure patterns:
```yaml
lol1: &lol1 lol
lol2: &lol2 [*lol1,*lol1,*lol1,*lol1,*lol1]
lol9: &lol9 [*lol8,*lol8,...]  # Exponential growth
```

Fix:
```python
import yaml

MAX_SIZE = 1024 * 1024  # 1MB
data = f.read(MAX_SIZE)
if len(data) == MAX_SIZE:
    raise ValueError("YAML too large")
cfg = yaml.safe_load(data)
```

Detection hints:
- `rg -n "^\s*[a-z0-9]+:\s*&\w+" | wc -l` (>50 anchors suspicious)
- `rg -n "\*\w+" | wc -l` (many aliases)
- YAML files >500KB

Rationale: YAML anchors create exponential data when parsed. Unlikely in HA configs but possible in malicious blueprints.

---

### YAML-HA-INCLUDES-001: !include Path Traversal

Severity: **Low** (HAOS restricts to /config)

Required:
- Custom `!include` implementations MUST validate paths under `/config`.
- Static includes only (no `{{ template() }}` in paths).
- No `..` traversal, absolute paths outside `/config`.

Insecure patterns:
```yaml
# BAD (conceptual): dynamic paths
!include "/config/{{ user }}/danger.yaml"

# Python helper
path = f"/config/{user_input}.yaml"  # Traversal possible
```

Fix:
```yaml
# GOOD: static paths only
automation: !include automations.yaml
scripts: !include_dir_merge_list scripts/
```

Detection hints:
- `rg -n "\!include.*{{|input_text|\$|" % config`
- Custom Python: `f"/config/{var}"` without validation
- `ls -l /config/*.yaml` (check ownership)

Rationale: HAOS `!include` restricts to config dir, but custom tooling may not.

---

### YAML-HA-PERMISSIONS-001: World-Readable Secrets

Severity: **Medium** (multi-container hosts)

Required:
- `/config/secrets.yaml`: `chmod 600`, owned by homeassistant.
- `/config/*.yaml` containing secrets: `chmod 600`.
- Backup configs must preserve permissions.

Insecure patterns:
```bash
-rw-r--r-- 1 root root secrets.yaml  # World-readable!
```

Fix:
```bash
chmod 600 /config/secrets.yaml /config/configuration.yaml
chown homeassistant:homeassistant /config/*.yaml
```

Detection hints:
```bash
find /config -name "*.yaml" -perm -004 -ls  # World-readable YAML
```

Rationale: Other local services/containers can read world-readable secrets.

---

### YAML-HA-TOKENS-001: Long-Lived Access Tokens Inline

Severity: **Medium** (same as secrets)

Required:
- LLATs (`Bearer eyJ...`) MUST use `!secret`.
- SHOULD use separate tokens per integration/app.
- SHOULD rotate unused tokens yearly.

Insecure patterns:
```yaml
rest:
  headers:
    Authorization: "Bearer eyJ0eXAiOiJKV1QiLCJhbGciOi..."  # Inline!
```

Fix: Same as YAML-HA-SECRETS-001.

Detection hints:
- `rg -n "Bearer\s+eyJ.{30,}"`
- LLATs in automation payloads

Rationale: LLATs = full HA API access. Leaked tokens = account takeover.

---

## What NOT to Report

For a single-user HAOS deployment, the following are NOT findings:

- `yaml.load()` in HAOS core itself (not in scope — core uses safe loaders)
- Minor key naming conventions that don't affect security
- `secrets.yaml` existing as plaintext (this is HA design, not a finding — only flag if world-readable)

---

## Sources

- PyYAML documentation — safe_load vs load: https://pyyaml.org/wiki/PyYAMLDocumentation
- Home Assistant secrets.yaml documentation: https://www.home-assistant.io/docs/configuration/secrets/
- Home Assistant Jinja2 templating: https://www.home-assistant.io/docs/configuration/templating/
- OWASP Deserialization: https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html

---

## Rule Checklist

| Rule ID | Topic | Checked? |
|---|---|---|
| YAML-HA-DESERIALIZATION-001 | Unsafe yaml.load() | ☐ |
| YAML-HA-SECRETS-001 | Hardcoded credentials | ☐ |
| YAML-HA-SECRETS-002 | secrets.yaml misusage | ☐ |
| YAML-HA-TEMPLATING-001 | Jinja2 injection | ☐ |
| YAML-HA-STRUCTURE-001 | Anchor/alias abuse | ☐ |
| YAML-HA-INCLUDES-001 | Path traversal | ☐ |
| YAML-HA-PERMISSIONS-001 | File permissions | ☐ |
| YAML-HA-TOKENS-001 | LLATs inline | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
