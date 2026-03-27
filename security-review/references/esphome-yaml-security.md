# ESPHome YAML Security Reference

This document is a **security reference** for ESPHome YAML configurations deployed on a mostly trusted home LAN, typically via the Home Assistant add-on or a standalone Home Assistant instance.

It is written as a set of **normative requirements** ("MUST/SHOULD/MAY") plus **audit rules** (what bad patterns look like, how to detect them, and how to fix/mitigate them).

## Overview

### Threat Model

- **Deployment:** ESPHome device (ESP32/ESP8266) managed via Home Assistant add-on or standalone HA
- **Trust boundary:** Home LAN; HA dashboard user is the sole authorized operator
- **Network exposure:** Local-only by default; device reachable only within the LAN
- **Severity calibration:** Credential exposure is High (enables LAN device takeover);
  missing TLS on local MQTT is Low (LAN-only traffic); OTA without password is High
  (enables arbitrary firmware flash from LAN)

### Scope

This document covers:
- WiFi and device credentials stored as plain literals instead of `!secret`
- Real `secrets.yaml` committed to version control
- Missing or weak OTA passwords
- Unencrypted ESPHome native API
- Unauthenticated web server and captive portal
- Anonymous or plaintext MQTT
- Verbose debug logging in production
- Open fallback APs and unnecessary captive portal
- Credential reuse across devices
- Unpinned or credential-leaking `external_components`
- Unsafe lambda input processing

---

## Rules (Generation + Audit)

### ESPHOME-CRED-001: Use `!secret` for Sensitive Values

Severity: **High** (credential exposure in backups, repos, logs)

Required:
- MUST store WiFi credentials, API encryption keys, OTA passwords, MQTT credentials, and web server auth credentials using `!secret` references.
- MUST NOT hardcode sensitive values as plain string literals.

Insecure patterns:
```yaml
wifi:
  ssid: "MyHomeWiFi"
  password: "supersecretwifi"

api:
  encryption:
    key: "F4xuaOTK6G3AeIbcEqn98U9yKzw9LSGfQU1WkfSVPEY="

ota:
  - platform: esphome
    password: "espota1234"

mqtt:
  broker: 192.168.1.10
  username: "homeassistant"
  password: "mqtt-pass"
```

Fix:
```yaml
wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password

api:
  encryption:
    key: !secret api_enc_key_lamp1

ota:
  - platform: esphome
    password: !secret ota_password_lamp1

mqtt:
  broker: 192.168.1.10
  username: !secret mqtt_user_lamp1
  password: !secret mqtt_pass_lamp1
```

Detection hints:
- `rg -nP '^(\s*)(password|key|username):\s*"[^"]+"' esphome/*.yaml`
- `rg -nP '^(\s*)(password|key|username):\s*[^!\s][^#]*$' esphome/*.yaml`

Rationale: ESPHome explicitly recommends `secrets.yaml` with `!secret` to keep sensitive values out of shared configs and Git repos. Hardcoded credentials leak through backups or public repos and enable immediate LAN device takeover.

---

### ESPHOME-CRED-002: Keep Real Secrets Out of Tracked `secrets.yaml`

Severity: **High** (WiFi and device credentials permanently exposed in Git history)

Required:
- MUST NOT commit real `secrets.yaml` files with live credentials to version control.
- MUST use a `secrets.yaml.example` template and `.gitignore` to exclude the real file.

Insecure patterns:
```yaml
# secrets.yaml — committed with real values
wifi_ssid: "MyRealSSID"
wifi_password: "RealPass123!"
api_enc_key_lamp1: "F4xuaOTK6G3AeIbcEqn98U9yKzw9LSGfQU1WkfSVPEY="
```

Fix:
```yaml
# secrets.yaml.example — committed
wifi_ssid: "<your-ssid-here>"
wifi_password: "<your-password-here>"
api_enc_key_lamp1: "<random-32-byte-base64-key>"
```

```gitignore
secrets.yaml
.esphome
ip_bans.yaml
known_devices.yaml
```

Detection hints:
- `rg -nP 'wifi_password:|api_enc_key|ota_password|mqtt_.*password' secrets.yaml`

Rationale: Once pushed to a remote, WiFi and device credentials are effectively public forever. Anyone with access to that remote can reconstruct device access and potentially join the home network.

---

### ESPHOME-CRED-003: Use Unique Per-Device Credentials (API, OTA, Web)

Severity: **Medium** (compromise of one device spreads to all)

Required:
- MUST use unique API encryption keys, OTA passwords, and web server credentials per device.
- WiFi credentials are intentionally shared; device credentials MUST NOT be.

Insecure patterns:
```yaml
# device1.yaml
api:
  encryption:
    key: !secret api_enc_key_shared
ota:
  - platform: esphome
    password: !secret ota_password_shared

# device2.yaml — same shared secrets
api:
  encryption:
    key: !secret api_enc_key_shared
```

Fix:
```yaml
# device1.yaml
api:
  encryption:
    key: !secret api_enc_key_lamp1
ota:
  - platform: esphome
    password: !secret ota_password_lamp1

# device2.yaml
api:
  encryption:
    key: !secret api_enc_key_lamp2
ota:
  - platform: esphome
    password: !secret ota_password_lamp2
```

Detection hints:
- `rg -n 'api_enc_key_shared' esphome/*.yaml`
- `rg -n 'ota_password_shared' esphome/*.yaml`

Rationale: Credential reuse means that compromise of one device immediately compromises all others. A vulnerability in a low-risk lamp can turn into full control over locks or alarms sharing the same OTA or API keys.

---

### ESPHOME-OTA-001: Require Strong OTA Passwords for `platform: esphome`

Severity: **High** (arbitrary firmware flash from LAN)

Required:
- MUST configure a strong, unique OTA password for ESPHome native OTA.
- MUST NOT use default, empty, or trivially weak passwords.

Insecure patterns:
```yaml
ota:
  - platform: esphome
    # No password set — anyone on the LAN can trigger OTA

ota:
  - platform: esphome
    password: "password"
```

Fix:
```yaml
ota:
  - platform: esphome
    password: !secret ota_password_lamp1
```

Detection hints:
- `rg -n '^[ \t]*ota:' esphome/*.yaml`
- `rg -nP 'ota:[\s\S]{0,5}password:\s*"(password|admin|ota|1234|test)"' esphome/*.yaml`

Rationale: OTA runs over the local network without transport encryption. On a home LAN where any compromised host can reach the ESP, lack of an OTA password allows arbitrary firmware replacement — equivalent to full device compromise.

---

### ESPHOME-OTA-002: Protect Web-Server-Based OTA with Authentication

Severity: **High** (web-server OTA bypasses ESPHome native OTA password checks)

Required:
- MUST enable HTTP authentication on `web_server:` if web-server OTA is enabled.
- SHOULD disable web-server OTA entirely if not needed.

Insecure patterns:
```yaml
web_server:
  port: 80
  ota:
    - platform: web_server
```

Fix:
```yaml
web_server:
  port: 80
  auth:
    username: !secret web_user_lamp1
    password: !secret web_pass_lamp1
  ota:
    - platform: web_server
```

Detection hints:
- `rg -n 'web_server:' esphome/*.yaml`
- `rg -n 'ota:\s*-\s*platform:\s*web_server' esphome/*.yaml`
- Review: ensure any file with web_server OTA also has `web_server: auth:`

Rationale: Web-server OTA bypasses ESPHome's native OTA password checks. Past CVEs have shown bugs in web_server authentication can expose OTA functionality even when credentials are misconfigured.

---

### ESPHOME-API-001: Always Use Native API Encryption, Never Plain `api:`

Severity: **High** (unauthenticated device control from LAN; remote crash via malformed protobuf)

Required:
- MUST configure `api:` with an `encryption:` block using a unique key per device.
- MUST NOT use the deprecated `api: password:` field.

Insecure patterns:
```yaml
api:
  # plaintext API, no encryption

api:
  password: !secret api_password  # deprecated
```

Fix:
```yaml
api:
  encryption:
    key: !secret api_enc_key_lamp1
```

Detection hints:
- `rg -nP '^[ \t]*api:[ \t]*$' esphome/*.yaml`
- `rg -nP 'api:[\s\S]{0,15}(password:)' esphome/*.yaml`
- `rg -n 'api_enc_key_shared' esphome/*.yaml`  # key reuse

Rationale: Unencrypted native API allows any LAN attacker who speaks the protocol to control devices without pairing. A CVE shows malformed protobuf messages can crash devices remotely when API encryption is disabled.

---

### ESPHOME-WEB-001: Do Not Run `web_server:` Without Authentication

Severity: **Medium** (device state and controls exposed to any LAN browser)

Required:
- MUST enable HTTP authentication if `web_server:` is enabled.
- SHOULD disable `web_server:` if not needed.

Insecure patterns:
```yaml
web_server:
  port: 80
  include_internal: true
```

Fix:
```yaml
web_server:
  port: 80
  include_internal: false
  auth:
    username: !secret web_user_lamp1
    password: !secret web_pass_lamp1
```

Detection hints:
- `rg -n '^[ \t]*web_server:' esphome/*.yaml`
- Review: any `web_server:` block lacking an `auth:` subsection is suspect

Rationale: Unauthenticated web UIs are trivial to crawl from any compromised browser on the LAN. Past vulnerabilities in ESPHome's web server auth have turned "monitor-only" into full remote control and firmware update surface.

---

### ESPHOME-MQTT-001: Avoid Anonymous or Weakly Authenticated MQTT

Severity: **Medium** (High if broker is shared with other systems)

Required:
- MUST configure MQTT with username and password; MUST NOT use anonymous access.
- SHOULD use distinct credentials per device or device class.

Insecure patterns:
```yaml
mqtt:
  broker: 192.168.1.10
  # No username/password — anonymous access
```

Fix:
```yaml
mqtt:
  broker: 192.168.1.10
  username: !secret mqtt_user_lamp1
  password: !secret mqtt_pass_lamp1
  port: 8883
  certificate_authority: !secret mqtt_ca
```

Detection hints:
- `rg -n '^[ \t]*mqtt:' esphome/*.yaml`
- `rg -nP 'mqtt:[\s\S]{0,15}(username:|password:)' esphome/*.yaml`
- Files where `mqtt:` appears but no username/password need review

Rationale: Anonymous MQTT allows any compromised host to publish/subscribe to all topics, controlling devices or exfiltrating sensor data across all ESPHome nodes.

---

### ESPHOME-MQTT-002: Use TLS for MQTT When Crossing Untrusted Networks

Severity: **Medium** (Low if broker and all clients are strictly LAN-only)

Required:
- MUST use TLS (port 8883) when connecting to brokers outside the trusted home LAN.
- MUST configure `certificate_authority` for remote broker connections.

Insecure patterns:
```yaml
mqtt:
  broker: "mqtt.example.com"  # remote broker
  port: 1883                  # plaintext
  username: !secret mqtt_user
  password: !secret mqtt_pass
```

Fix:
```yaml
mqtt:
  broker: "mqtt.example.com"
  port: 8883
  username: !secret mqtt_user
  password: !secret mqtt_pass
  certificate_authority: !secret mqtt_ca
  skip_cert_cn_check: false
```

Detection hints:
- `rg -n 'mqtt:' esphome/*.yaml`
- `rg -nP 'mqtt:[\s\S]{0,40}(certificate_authority|tls|port:\s*8883)' esphome/*.yaml`
- Review: any remote broker (non-RFC1918 hostname) without TLS is suspect

Rationale: Plain MQTT across untrusted networks exposes sensor and control traffic to interception and manipulation. TLS prevents trivial credential theft and command injection.

---

### ESPHOME-LOG-001: Avoid `DEBUG`/`VERBOSE` Logging in Production

Severity: **Medium** (sensitive context exposed in logs and serial output)

Required:
- SHOULD set `logger: level:` to `INFO` or `WARN` in production configs.
- MUST NOT commit `DEBUG` or `VERBOSE` logging to production.

Insecure patterns:
```yaml
logger:
  level: DEBUG

logger:
  level: VERBOSE
```

Fix:
```yaml
logger:
  level: INFO
```

Detection hints:
- `rg -nP 'logger:[\s\S]{0,5}level:\s*(DEBUG|VERBOSE)' esphome/*.yaml`

Rationale: `DEBUG` includes detailed sensor readings, WiFi SSIDs, error traces, and internal network details. Verbose logs expand the data available to an attacker after compromising Home Assistant.

---

### ESPHOME-NET-001: Do Not Use Open or Weak Fallback APs

Severity: **High** (open AP allows WiFi reconfiguration and firmware upload)

Required:
- MUST configure a strong password for the fallback AP (`ap:` block).
- MUST NOT leave the fallback AP open.

Insecure patterns:
```yaml
wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  ap:
    ssid: "Livingroom Fallback Hotspot"   # no password – open AP

wifi:
  ssid: "MYSSID"
  password: "mypassword"
  ap:
    ssid: "${name}"
    password: "mypassword"  # same as main WiFi
```

Fix:
```yaml
wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  ap:
    ssid: "Lamp1 Fallback Hotspot"
    password: !secret fallback_ap_password_lamp1

captive_portal:
```

Detection hints:
- `rg -nP '^[ \t]*ap:[\s\S]{0,5}(?<!password:)' esphome/*.yaml`
- `rg -nP 'ap:[\s\S]{0,5}password:\s*"?"?$' esphome/*.yaml`

Rationale: Fallback APs expose a captive portal for WiFi reconfiguration and firmware upload. Open or trivially protected APs let nearby attackers connect during outages and take over the device.

---

### ESPHOME-NET-002: Only Enable Captive Portal and Fallback AP if Needed

Severity: **Medium** (unnecessary attack surface on fixed in-home devices)

Required:
- SHOULD disable `captive_portal:` and fallback `ap:` for devices with easy physical or serial access.
- SHOULD keep them only for devices that are hard to reach and reflash.

Insecure patterns:
```yaml
wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  ap:
    ssid: "Livingroom Fallback Hotspot"
    password: !secret wifi_ap_password

captive_portal:
```

Fix:
```yaml
wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  # No fallback AP for devices that are easy to reach and reflash via serial
```

Detection hints:
- `rg -n 'captive_portal:' esphome/*.yaml`
- `rg -n '^[ \t]*ap:' esphome/*.yaml`
- Review: consider disabling for easily accessible devices

Rationale: Each fallback AP and captive portal is an additional management interface. Disabling unnecessary fallback reduces potential entry points for attackers.

---

### ESPHOME-COMP-001: Pin `external_components:` to Stable Refs

Severity: **Medium** (upstream changes can silently introduce vulnerable code)

Required:
- MUST pin `external_components:` git sources to a specific tag or commit via `ref:`.
- SHOULD set `refresh: never` when `ref` points to a tag.

Insecure patterns:
```yaml
external_components:
  - source:
      type: git
      url: https://github.com/kbx81/esphome_external_components
    components:
      - esp32_rmt_dop_led_h_bridge
```

Fix:
```yaml
external_components:
  - source:
      type: git
      url: https://github.com/kbx81/esphome_external_components
      ref: v1.2.3
    components:
      - esp32_rmt_dop_led_h_bridge
    refresh: never
```

Detection hints:
- `rg -n 'external_components:' esphome/*.yaml`
- `rg -nP 'external_components:[\s\S]{0,40}type:\s*git' esphome/*.yaml`
- Review: ensure blocks specify a `ref:` and optionally `refresh: never`

Rationale: Unpinned external components can change behavior or receive malicious updates without any YAML change, making reproducible builds and security review difficult.

---

### ESPHOME-COMP-002: Never Hardcode Git Credentials for `external_components:`

Severity: **Medium** (private repo credentials exposed in backups and repos)

Required:
- MUST use `!secret` for git credentials in `external_components:`.
- MUST NOT store private repo credentials as plain string literals.

Insecure patterns:
```yaml
external_components:
  - source:
      type: git
      url: https://git.example.com/private/esphome-components.git
      username: "ci-user"
      password: "supersecret"
    components:
      - private_sensor
```

Fix:
```yaml
external_components:
  - source:
      type: git
      url: https://git.example.com/private/esphome-components.git
      username: !secret git_username
      password: !secret git_password
    components:
      - private_sensor
```

Detection hints:
- `rg -nP 'external_components:[\s\S]{0,40}(username|password):\s*"[^"]+"' esphome/*.yaml`

Rationale: Git credentials in `external_components:` are stored in cleartext in the `.esphome` directory and leak via backups or public repos, potentially granting access to private repositories or CI runners.

---

### ESPHOME-COMP-003: Review Lambdas Processing HTTP/MQTT Input

Severity: **Medium** (spoofed data can corrupt device state or trigger unsafe actions)

Required:
- SHOULD validate and bound input data in lambdas that process HTTP or MQTT responses.
- SHOULD check for key existence and range before using values from JSON payloads.

Insecure patterns:
```yaml
http_request:
  id: http_request_data
  verify_ssl: false
  on_response:
    then:
      - lambda: |-
          std::string response_data = id(http_request_data).get_string();
          json::parse_json(response_data, [](JsonObject root) {
            id(power).publish_state(root["total_power"]);
          });

mqtt:
  on_json_message:
    topic: external/sensor
    then:
      - lambda: |-
          float t = x["temperature.value"];  // no validation
          id(temperature) = t;
```

Fix:
```yaml
http_request:
  id: http_request_data
  verify_ssl: true
  on_response:
    then:
      - lambda: |-
          std::string response_data = id(http_request_data).get_string();
          if (response_data.empty()) return;
          json::parse_json(response_data, [](JsonObject root) {
            if (!root.containsKey("total_power")) return;
            id(power).publish_state(root["total_power"]);
          });

mqtt:
  on_json_message:
    topic: external/sensor
    then:
      - lambda: |-
          if (!x.containsKey("temperature")) return;
          float t = x["temperature"]["value"];
          if (t > -50 && t < 150) {
            id(temperature) = t;
          }
```

Detection hints:
- `rg -n 'http_request:' esphome/*.yaml`
- `rg -n 'on_response:' esphome/*.yaml`
- `rg -n 'on_json_message:' esphome/*.yaml`
- `rg -n 'lambda: \|-' esphome/*.yaml`
- Manual review: focus on lambdas tied to http_request or mqtt input

Rationale: Lambdas processing untrusted HTTP or MQTT data can be exploited to corrupt device state. Validating and bounding inputs prevents spoofed messages from causing unsafe actuator behavior.

---

## What NOT to Report

These findings are **out of scope** for ESPHome on a home LAN:

- **Missing HTTPS for the device's own HTTP server** — ESP32/ESP8266 cannot serve TLS natively in most deployments; protection is provided by LAN segmentation and optional auth.
- **Rate limiting on embedded HTTP endpoints** — Resource constraints on microcontrollers make sophisticated rate limiting impractical; focus on strong credentials instead.
- **Absence of 2FA** — ESPHome does not implement MFA; access control is based on shared secrets consistent with common IoT practices.
- **TLS for MQTT when broker and device are on the same trusted LAN segment** — LAN-only MQTT without TLS is Low severity; flag only when crossing untrusted networks.
- **`logger: level: DEBUG` during active development** — Only flag if committed as a production config.

---

## Sources

- ESPHome Security Best Practices: https://esphome.io/guides/security_best_practices/
- ESPHome YAML and secrets documentation: https://esphome.io/guides/faq/
- ESPHome API component: https://esphome.io/components/api/
- ESPHome OTA platform: https://esphome.io/components/ota/esphome/
- ESPHome Web Server component: https://esphome.io/components/web_server/
- ESPHome MQTT component: https://esphome.io/components/mqtt/
- ESPHome Logger component: https://esphome.io/components/logger/
- ESPHome Captive Portal: https://esphome.io/components/captive_portal/
- ESPHome WiFi component: https://esphome.io/components/wifi/
- ESPHome external_components: https://esphome.io/components/external_components/
- OWASP IoT Security Verification Standard: https://github.com/OWASP/IoT-Security-Verification-Standard-ISVS
- OWASP MQTT Guide: https://owasp.org/www-project-mqtt-guide/
- CVE-2021-41104 (web_server OTA auth bypass): https://www.cvedetails.com/cve/CVE-2021-41104/
- CVE-2025-57808 (ESP-IDF web auth bypass): https://mondoo.com/vulnerability-intelligence/vulnerability/CVE-2025-57808
- CVE-2026-23833 (API DoS without encryption): https://mondoo.com/vulnerability-intelligence/vulnerability/CVE-2026-23833

---

## Rule Checklist

| Rule ID | Title | Checked? |
|---|---|---|
| ESPHOME-CRED-001 | Use !secret for Sensitive Values | ☐ |
| ESPHOME-CRED-002 | Keep Real Secrets Out of Tracked secrets.yaml | ☐ |
| ESPHOME-CRED-003 | Use Unique Per-Device Credentials | ☐ |
| ESPHOME-OTA-001 | Require Strong OTA Passwords | ☐ |
| ESPHOME-OTA-002 | Protect Web-Server OTA with Authentication | ☐ |
| ESPHOME-API-001 | Always Use Native API Encryption | ☐ |
| ESPHOME-WEB-001 | Do Not Run web_server Without Authentication | ☐ |
| ESPHOME-MQTT-001 | Avoid Anonymous or Weakly Authenticated MQTT | ☐ |
| ESPHOME-MQTT-002 | Use TLS for MQTT When Crossing Untrusted Networks | ☐ |
| ESPHOME-LOG-001 | Avoid DEBUG/VERBOSE Logging in Production | ☐ |
| ESPHOME-NET-001 | Do Not Use Open or Weak Fallback APs | ☐ |
| ESPHOME-NET-002 | Only Enable Captive Portal and Fallback AP if Needed | ☐ |
| ESPHOME-COMP-001 | Pin external_components to Stable Refs | ☐ |
| ESPHOME-COMP-002 | Never Hardcode Git Credentials | ☐ |
| ESPHOME-COMP-003 | Review Lambdas Processing HTTP/MQTT Input | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
