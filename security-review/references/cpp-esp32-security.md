# C++ ESP32/ESP8266 Firmware Security Reference

This document is a **security reference** for custom C++ firmware on ESP32/ESP8266, built with Arduino or PlatformIO and deployed as home-automation devices on a local LAN.

It is written as a set of **normative requirements** ("MUST/SHOULD/MAY") plus **audit rules** (what bad patterns look like, how to detect them, and how to fix/mitigate them).

## Overview

### Threat Model

- **Deployment:** Custom C++ firmware on ESP32/ESP8266, home automation device on local LAN
- **Trust boundary:** Home LAN; device owner is the sole authorized operator
- **Network exposure:** Local-only; may communicate with external services (Telegram, cloud APIs) over internet-facing connections
- **Severity calibration:** Hardcoded credentials are High (critical pre-publication risk for GitHub); setInsecure() TLS is High for internet-bound connections, Low for LAN-only; unauthenticated OTA is High (arbitrary firmware flash from LAN)
- **Source code risk:** These projects are often published to GitHub — credential exposure in committed files is the highest-impact pre-publication risk

### Scope

This document covers:
- Hardcoded WiFi, MQTT, HTTP API credentials in source files
- `secrets.h` tracked in Git instead of ignored
- `WiFiClientSecure::setInsecure()` disabling TLS validation
- Plaintext HTTP for cloud services
- Unauthenticated OTA endpoints
- Unauthenticated HTTP configuration/update routes
- Unsafe C string functions and buffer handling
- Plaintext MQTT with credentials
- Overly broad MQTT subscriptions
- Unbounded DynamicJsonDocument for untrusted data
- Ignoring deserializeJson() errors
- Disabling hardware watchdog
- Shipping with placeholder or default credentials

---

## Rules (Generation + Audit)

### CPP-ESP32-CRED-001: Hard-coded Wi-Fi/API/MQTT Credentials in Source

Severity: **High** (credential exposure in GitHub repos and firmware images)

Required:
- MUST NOT hardcode WiFi SSIDs, passwords, API tokens, MQTT credentials, or OTA passwords as literals in source files.
- MUST store credentials in a separate `secrets.h` (or similar) that is excluded from version control.

Insecure patterns:
```cpp
// main.cpp
const char* WIFI_SSID     = "MyHomeWiFi";
const char* WIFI_PASSWORD = "SuperSecret123";

const char* MQTT_USER = "ha_user";
const char* MQTT_PASS = "ha_password";

const char* API_TOKEN = "sk_live_abcdef...";
```

Fix:
```cpp
// secrets.h (NOT committed)
#pragma once
#define WIFI_SSID       "REPLACE_WITH_SSID"
#define WIFI_PASSWORD   "REPLACE_WITH_PASSWORD"
#define MQTT_USER       "REPLACE_WITH_USER"
#define MQTT_PASS       "REPLACE_WITH_PASS"
#define API_TOKEN       "REPLACE_WITH_TOKEN"

// main.cpp
#include "secrets.h"

WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
```

Detection hints:
- `rg -n "(WIFI_?SSID|WIFI_?PASSWORD|MQTT_(USER|PASS)|API_(KEY|TOKEN)|BEARER_TOKEN|OTA_PASSWORD)" -g'*.{ino,cpp,h}'`

Rationale: OWASP classifies hardcoded credentials as CWE-798. IoT researchers routinely extract WiFi and API keys from firmware and GitHub repos, leading to compromise of home networks.

---

### CPP-ESP32-CRED-002: secrets.h Tracked in Git Instead of Ignored

Severity: **High** (pre-publication; credentials recoverable from Git history forever)

Required:
- MUST exclude `secrets.h`, `credentials.h`, and similar from version control via `.gitignore`.
- MUST publish a `secrets.h.example` template with dummy values instead.

Insecure patterns:
```gitignore
# PlatformIO
.pio
.vscode
# Missing: secrets.h exclusion
```

Fix:
```gitignore
# PlatformIO
.pio/
.cmake/

# Local secrets (never commit)
secrets.h
include/secrets.h
src/secrets.h
wifi_secrets.h
```

```cpp
// include/secrets.h.example (committed)
#pragma once
#define WIFI_SSID     "CHANGE_ME"
#define WIFI_PASSWORD "CHANGE_ME"
```

Detection hints:
- `rg -n "#define\s+WIFI_?(SSID|PASSWORD)|MQTT_(USER|PASS)|API_(KEY|TOKEN)" include/ src/ -g'secrets*.h'`
- `rg -n "secrets\.h" .gitignore`  # should find an exclude entry

Rationale: If `secrets.h` is tracked, rotating or deleting credentials later does not remove them from Git history. Anyone cloning the repo can recover WiFi and API credentials permanently.

---

### CPP-ESP32-TLS-001: Use of WiFiClientSecure::setInsecure()

Severity: **High** (internet/cloud endpoints) / **Medium** (purely LAN-only telemetry)

Required:
- MUST NOT call `setInsecure()` before HTTPS or MQTT-over-TLS connections.
- MUST configure CA certificates via `setCACert()` to validate server certificates.

Insecure patterns:
```cpp
WiFiClientSecure client;
client.setInsecure();  // disables certificate validation

if (!client.connect("api.example.com", 443)) {
  Serial.println("Connection failed");
}
```

Fix:
```cpp
#include <WiFiClientSecure.h>

extern const char *root_ca;  // PEM-encoded CA cert in PROGMEM

WiFiClientSecure client;

void setup() {
  client.setCACert(root_ca); // enable server certificate validation
  if (!client.connect("api.example.com", 443)) {
    Serial.println("TLS connection failed");
  }
}
```

Detection hints:
- `rg -n "setInsecure\s*\(" -g'*.{ino,cpp,h}'`

Rationale: Disabling certificate validation exposes the device to man-in-the-middle attacks. Any attacker on the LAN or upstream path can impersonate the server, read or modify all traffic, and steal tokens or inject commands.

---

### CPP-ESP32-TLS-002: HTTPS Without Explicit Trust Anchors

Severity: **High** (cloud APIs) / **Medium** (hobby/test systems)

Required:
- MUST set a CA certificate, certificate bundle, or fingerprint when using HTTPS.
- MUST NOT rely on `setInsecure()` as a substitute for proper trust configuration.

Insecure patterns:
```cpp
WiFiClientSecure client;
client.setInsecure();  // no CA, no fingerprint

HTTPClient https;
https.begin(client, "https://example.com/api");
int code = https.GET();
```

Fix:
```cpp
WiFiClientSecure client;
client.setCACert(root_ca); // or client.setFingerprint(sha1_fingerprint);

HTTPClient https;
https.begin(client, "https://example.com/api");
int code = https.GET();
```

Detection hints:
- `rg -n "https://" -g'*.{ino,cpp,h}'`
- `rg -n "setCACert\(|setFingerprint\(" -g'*.{ino,cpp,h}'`
- Files using HTTPS without corresponding CA/fingerprint configuration need review

Rationale: Using TLS without a trust anchor degenerates into "opportunistic encryption" — any certificate is accepted, which does not meet OWASP requirements for secure channels. Compromised DNS or routers can redirect traffic unless certificates are validated.

---

### CPP-ESP32-TLS-003: Plaintext HTTP for Internet or Credentialed Services

Severity: **High** (credentials or actuator commands in transit)

Required:
- MUST use `WiFiClientSecure` with TLS for any internet-facing endpoints.
- MUST NOT send authentication headers, API keys, or control commands over plaintext HTTP.

Insecure patterns:
```cpp
WiFiClient client;
HTTPClient http;

http.begin(client, "http://cloud.example.com/api/update_state");
http.addHeader("Authorization", "Bearer " + apiToken);
http.POST(payload);
```

Fix:
```cpp
WiFiClientSecure client;
client.setCACert(root_ca);
HTTPClient https;

https.begin(client, "https://cloud.example.com/api/update_state");
https.addHeader("Authorization", "Bearer " + apiToken);
https.POST(payload);
```

Detection hints:
- `rg -n "http://" -g'*.{ino,cpp,h}'`
- Review: flag `http://` when Authorization headers, tokens, or actuator commands are present

Rationale: Plaintext HTTP lets attackers on the shared WiFi or ISP path sniff credentials and inject commands. Even on a home LAN, compromised smart devices or guests can capture or replay plaintext traffic.

---

### CPP-ESP32-OTA-001: OTA (ArduinoOTA/ElegantOTA) Without Authentication

Severity: **High** (arbitrary firmware flash from LAN)

Required:
- MUST call `ArduinoOTA.setPassword()` with a strong, unique password before `ArduinoOTA.begin()`.
- MUST NOT ship OTA-enabled firmware without authentication.

Insecure patterns:
```cpp
#include <ArduinoOTA.h>

void setup() {
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  ArduinoOTA.begin();  // no password set
}
```

Fix:
```cpp
#include <ArduinoOTA.h>

void setup() {
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  ArduinoOTA.setPassword(OTA_PASSWORD);
  ArduinoOTA.begin();
}
```

Detection hints:
- `rg -n "ArduinoOTA\.begin\s*\(" -g'*.{ino,cpp,h}'`
- `rg -n "ArduinoOTA\.setPassword\s*\(" -g'*.{ino,cpp,h}'`
- Files with `ArduinoOTA.begin()` but no `setPassword` need review

Rationale: OTA endpoints accepting firmware without authentication grant root access to the device. An attacker can replace firmware, extract stored credentials, and permanently backdoor the controller.

---

### CPP-ESP32-OTA-002: Weak or Hard-coded OTA Passwords

Severity: **High** (weak passwords easily brute-forced or sniffed)

Required:
- MUST use strong, random passwords for OTA (16+ characters, mixed case, digits, symbols).
- MUST store OTA passwords in `secrets.h`, not hardcoded literals.

Insecure patterns:
```cpp
ArduinoOTA.setPassword("123");        // example default
ArduinoOTA.setPassword("admin");
```

Fix:
```cpp
// secrets.h
#define OTA_PASSWORD "xP9!u3Zk#7eL2bUa"  // 16+ chars, random

// main.cpp
ArduinoOTA.setPassword(OTA_PASSWORD);
```

Detection hints:
- `rg -n "ArduinoOTA\.setPassword\s*\(\s*\"(123|admin|password|ota|12345)\"" -g'*.{ino,cpp,h}'`

Rationale: Weak OTA passwords can be brute-forced offline or sniffed from unencrypted firmware traffic. Storing strong random passwords in untracked headers significantly reduces this risk.

---

### CPP-ESP32-HTTP-001: Unauthenticated Configuration or Update Endpoints

Severity: **High** (sensitive config and OTA exposed to any LAN client)

Required:
- MUST wrap sensitive routes (`/config`, `/settings`, `/update`, `/ota`) with `request->authenticate()` or equivalent auth middleware.
- MUST NOT expose admin functionality without credentials.

Insecure patterns:
```cpp
AsyncWebServer server(80);

server.on("/config", HTTP_POST, [](AsyncWebServerRequest *request) {
  request->send(200, "text/plain", "OK");
});

server.on("/update", HTTP_POST, [](AsyncWebServerRequest *request) {
  // Custom firmware upload handler
});
```

Fix:
```cpp
const char *http_username = "admin";
const char *http_password = "strong-secret";

AsyncWebServer server(80);

server.on("/config", HTTP_POST, [](AsyncWebServerRequest *request) {
  if (!request->authenticate(http_username, http_password)) {
    return request->requestAuthentication();
  }
  request->send(200, "text/plain", "OK");
});

server.on("/update", HTTP_POST, [](AsyncWebServerRequest *request) {
  if (!request->authenticate(http_username, http_password)) {
    return request->requestAuthentication();
  }
});
```

Detection hints:
- `rg -n "server\.on\(\"/(config|settings|update|ota|admin)" -g'*.{ino,cpp,h}'`
- `rg -n "request->authenticate\s*\(" -g'*.{ino,cpp,h}'`
- Sensitive routes without `authenticate()` need review

Rationale: Unauthenticated admin routes let any LAN device change broker endpoints, redirect telemetry, or upload hostile firmware, violating OWASP's requirement that admin interfaces require strong authentication.

---

### CPP-ESP32-HTTP-002: Static API Tokens Compared with `==` in Handlers

Severity: **Medium** (brute-force and timing attack risk)

Required:
- SHOULD use constant-time comparison for static token validation.
- MUST store API tokens in non-tracked headers as with other credentials.

Insecure patterns:
```cpp
const char *API_TOKEN = "myapitoken";

server.on("/api/command", HTTP_POST, [](AsyncWebServerRequest *request) {
  String token = request->arg("token");
  if (token != API_TOKEN) {
    request->send(401, "text/plain", "Unauthorized");
    return;
  }
});
```

Fix:
```cpp
#include <mbedtls/md.h>

bool timingSafeEquals(const String &a, const String &b) {
  if (a.length() != b.length()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.length(); ++i) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

server.on("/api/command", HTTP_POST, [](AsyncWebServerRequest *request) {
  String token = request->arg("token");
  if (!timingSafeEquals(token, API_TOKEN)) {
    request->send(401, "text/plain", "Unauthorized");
    return;
  }
});
```

Detection hints:
- `rg -n "arg\(\"(token|apikey|api_key)\"\).*==|strcmp\s*\(" -g'*.{ino,cpp,h}'`

Rationale: Simple `==` comparison is vulnerable to timing attacks and easier to brute-force. Constant-time comparison mitigates timing leaks while tokens remain in non-tracked headers.

---

### CPP-ESP32-BUF-001: Use of Unsafe C String Functions

Severity: **High** (buffer overflow; crash or code execution potential)

Required:
- MUST NOT use `strcpy`, `strcat`, `sprintf`, `vsprintf`, or `gets` with data from network input, HTTP/MQTT payloads, or user configuration.
- MUST use bounded equivalents: `strncpy`, `snprintf`.

Insecure patterns:
```cpp
char topic;
char payload;

strcpy(topic, message.topic);
sprintf(payload, "%s", message.payload);
```

Fix:
```cpp
char topic[64];
char payload[256];

strncpy(topic, message.topic, sizeof(topic) - 1);
topic[sizeof(topic) - 1] = '\0';

snprintf(payload, sizeof(payload), "%s", message.payload);
```

Detection hints:
- `rg -n "\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\(" -g'*.{ino,cpp,h}'`

Rationale: Functions without bounds checking can overflow buffers when input is longer than expected. On ESP32/ESP8266 this can corrupt stack or heap, leading to crashes or potential code execution.

---

### CPP-ESP32-BUF-002: Parsing Variable-Length Input into Fixed Buffers Without Size Checks

Severity: **Medium** to **High** (DoS; potential memory corruption)

Required:
- MUST limit reads to buffer size when using `client.readBytes()`, `request->arg()`, or similar methods.
- MUST reject or truncate oversized messages.

Insecure patterns:
```cpp
char body[64];
int len = client.readBytes(body, 1024);  // may overflow body
body[len] = '\0';
```

Fix:
```cpp
char body[64];
int len = client.readBytes(body, sizeof(body) - 1);
body[len] = '\0';

if (len == sizeof(body) - 1 && client.available()) {
  // Truncate or reject overly large requests
}
```

Detection hints:
- `rg -n "\bchar\s+[a-zA-Z0-9_]+\s*\[\s*(16|32|64|128|256|512)\s*\]" -g'*.{ino,cpp,h}'`
- Manual review: nearby `readBytes`, `readString`, `client.read`, `memcpy` usage

Rationale: Deliberately oversized HTTP or MQTT messages can overflow buffers, causing repeated resets or undefined behavior in safety-critical controllers.

---

### CPP-ESP32-MQTT-001: MQTT With Credentials Over Plaintext (Port 1883)

Severity: **High** (credentials and control traffic transmitted in cleartext)

Required:
- MUST use TLS (port 8883) for MQTT when credentials are involved.
- MUST configure `WiFiClientSecure` with CA certificates for MQTT-over-TLS.

Insecure patterns:
```cpp
WiFiClient espClient;
PubSubClient client(espClient);

client.setServer(mqtt_server, 1883);
client.connect("esp32", mqtt_user, mqtt_pass);  // creds in cleartext
```

Fix:
```cpp
WiFiClientSecure espClient;
espClient.setCACert(root_ca);
PubSubClient client(espClient);

client.setServer(mqtt_server, 8883);
client.connect("esp32", mqtt_user, mqtt_pass);
```

Detection hints:
- `rg -n "setServer\s*\(.*,(\s*)1883\s*\)" -g'*.{ino,cpp,h}'`

Rationale: Plaintext MQTT transmits credentials and all topics unencrypted. Attackers on the LAN can capture them with basic packet sniffing, gaining full control over lights, locks, or heating systems.

---

### CPP-ESP32-MQTT-002: Overly Broad MQTT Subscriptions for Actuator Control

Severity: **Medium** (any broker publisher can trigger actuators)

Required:
- SHOULD subscribe to specific, narrow topics rather than wildcards.
- MUST validate topic structure and payload format before triggering actions.

Insecure patterns:
```cpp
client.subscribe("home/#");

void callback(char* topic, byte* payload, unsigned int length) {
  if (strstr(topic, "/relay")) {
    digitalWrite(RELAY_PIN, payload == '1');
  }
}
```

Fix:
```cpp
client.subscribe("home/livingroom/relay/set");

void callback(char* topic, byte* payload, unsigned int length) {
  if (strcmp(topic, "home/livingroom/relay/set") != 0) return;
  if (length != 1 || (payload != '0' && payload != '1')) return;
  digitalWrite(RELAY_PIN, payload == '1');
}
```

Detection hints:
- `rg -n "subscribe\s*\(\s*\"(#+|.*/#|home/#|.*/set\")" -g'*.{ino,cpp,h}'`

Rationale: Wildcard subscriptions ship into production, letting any publisher on the broker inject control messages. Narrow topics and explicit validation prevent rogue data from triggering actuators.

---

### CPP-ESP32-JSON-001: Unbounded DynamicJsonDocument for Untrusted Data

Severity: **Medium** (DoS; memory exhaustion leading to device resets)

Required:
- MUST bound `DynamicJsonDocument` capacity based on expected JSON schema, not available heap.
- MUST enforce maximum read size for deserialization.

Insecure patterns:
```cpp
DynamicJsonDocument doc(ESP.getMaxAllocHeap());
DeserializationError err = deserializeJson(doc, client);
```

Fix:
```cpp
StaticJsonDocument<512> doc;

DynamicJsonDocument doc(1024);

DeserializationError err = deserializeJson(doc, client, 1024);
if (err) {
  // handle error
}
```

Detection hints:
- `rg -n "DynamicJsonDocument\s+\w+\s*\(ESP\.getMaxAllocHeap\(" -g'*.{ino,cpp,h}'`

Rationale: Untrusted JSON into massive dynamic documents lets an attacker send large payloads that exhaust RAM and crash the device or starve other tasks.

---

### CPP-ESP32-JSON-002: Ignoring `deserializeJson()` Errors

Severity: **Medium** (malformed input interpreted as valid commands)

Required:
- MUST check the return value of `deserializeJson()` before accessing fields.
- MUST reject or handle invalid JSON gracefully.

Insecure patterns:
```cpp
StaticJsonDocument<256> doc;
deserializeJson(doc, payload);  // return value ignored

const char* cmd = doc["cmd"];      // may be null or invalid
int temp = doc["temp"];           // may read garbage
```

Fix:
```cpp
StaticJsonDocument<256> doc;
DeserializationError err = deserializeJson(doc, payload);
if (err) {
  return;
}

const char* cmd = doc["cmd"] | "";
int temp = doc["temp"] | 0;
```

Detection hints:
- `rg -n "deserializeJson\s*\(.*\);" -g'*.{ino,cpp,h}' | rg -v "DeserializationError|if\s*\("`

Rationale: Malformed JSON leads to default-constructed or stale values being used as commands, causing unexpected behavior or unsafe actuator states.

---

### CPP-ESP32-WDT-001: Disabling Hardware/Task Watchdog in Production Code

Severity: **Medium** (safety/fail-safe impact for devices controlling actuators)

Required:
- MUST NOT disable the hardware or task watchdog in production code.
- MUST periodically feed the watchdog in long-running loops.

Insecure patterns:
```cpp
#include <esp_task_wdt.h>

void setup() {
  disableCore0WDT();  // permanently disable WDT
}

void loop() {
  while (true) {
    // blocking work, never yields
  }
}
```

Fix:
```cpp
#include <esp_task_wdt.h>

void setup() {
  esp_task_wdt_init(5, true);  // 5s timeout, reset on hang
  esp_task_wdt_add(NULL);      // subscribe current task
}

void loop() {
  // Do work...
  esp_task_wdt_reset();  // feed watchdog periodically
}
```

Detection hints:
- `rg -n "disableCore0WDT\s*\(|esp_task_wdt_delete\s*\(" -g'*.{ino,cpp,h}'`

Rationale: For devices controlling heaters, pumps, or motors, a stuck loop without watchdog reset can leave actuators on indefinitely. Keeping the watchdog enabled enforces fail-safe behavior.

---

### CPP-ESP32-DEFAULT-001: Shipping With Placeholder or Default Credentials Enabled

Severity: **High** (published defaults enable mass exploitation)

Required:
- MUST enforce non-default credentials at build or first-boot time.
- MUST refuse to start services if placeholder values are detected.

Insecure patterns:
```cpp
#define WIFI_SSID     "YOUR_SSID"
#define WIFI_PASSWORD "12345678"
#define HTTP_USER     "admin"
#define HTTP_PASS     "admin"

WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
```

Fix:
```cpp
#define WIFI_SSID     "CHANGE_ME"
#define WIFI_PASSWORD "CHANGE_ME"

void setup() {
  if (strcmp(WIFI_SSID, "CHANGE_ME") == 0 ||
      strcmp(WIFI_PASSWORD, "CHANGE_ME") == 0) {
    while (true) { delay(1000); }  // refuse to start
  }
}
```

Detection hints:
- `rg -n "\"(CHANGE_ME|YOUR_SSID|YOUR_PASSWORD|password|admin|12345678)\"" -g'*.{ino,cpp,h}'`

Rationale: Placeholder strings from tutorials frequently end up in production. Enforcing non-default credentials at build or first-boot ensures a more secure baseline and prevents mass exploitation via published defaults.

---

## What NOT to Report

These findings are **out of scope** for C++ ESP32 on a home LAN:

- **Use of Arduino `String` class** — heap fragmentation is a stability concern, not a security vulnerability.
- **Missing HTTPS for device-to-device LAN communication where TLS termination is not feasible on the microcontroller** — document the trade-off.
- **Absence of memory-safe language features** — C++ is the only realistic option for this platform.
- **Use of `malloc`/`free` instead of RAII** — code style, not a security finding.
- **`Serial.print` debug output** — only a risk if device UART is physically accessible.

---

## Sources

- OWASP IoT Security Verification Standard: https://github.com/OWASP/IoT-Security-Verification-Standard-ISVS
- OWASP Embedded Application Security: https://owasp.org/www-project-embedded-application-security/
- OWASP MQTT Guide: https://owasp.org/www-project-mqtt-guide/
- OWASP Use of Hard-coded Passwords (CWE-798): https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password
- ArduinoOTA security vulnerability: https://github.com/esp8266/Arduino/issues/4113
- ESP32 HTTPS Requests (Arduino IDE): https://randomnerdtutorials.com/esp32-https-requests/
- WiFiClientSecure - arduino-esp32: https://git.liberatedsystems.co.uk/jacob.eva/arduino-esp32/src/commit/4d95e3a7ea072ac61ff0eb24b3304db47de96712/libraries/WiFiClientSecure
- ESP32 Secure Boot and Flash Encryption: https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/
- ArduinoJson documentation: https://arduinojson.org/v6/api/json/deserializejson/
- ESP32 Watchdog: https://jensd.dk/doc/esp32/wd.html
- Secure MQTT PubSub Client: https://github.com/JojoDevel/Secure-Pub-Sub-Client
- ESP32/ESP8266 Web Server HTTP Authentication: https://randomnerdtutorials.com/esp32-esp8266-web-server-http-authentication/
- Hiding credentials on PlatformIO: https://www.lukebrown.us/2021/04/25/hiding-credentials-on-platformio-projects/

---

## Rule Checklist

| Rule ID | Title | Checked? |
|---|---|---|
| CPP-ESP32-CRED-001 | Hard-coded Wi-Fi/API/MQTT Credentials in Source | ☐ |
| CPP-ESP32-CRED-002 | secrets.h Tracked in Git Instead of Ignored | ☐ |
| CPP-ESP32-TLS-001 | Use of WiFiClientSecure::setInsecure() | ☐ |
| CPP-ESP32-TLS-002 | HTTPS Without Explicit Trust Anchors | ☐ |
| CPP-ESP32-TLS-003 | Plaintext HTTP for Internet or Credentialed Services | ☐ |
| CPP-ESP32-OTA-001 | OTA Without Authentication | ☐ |
| CPP-ESP32-OTA-002 | Weak or Hard-coded OTA Passwords | ☐ |
| CPP-ESP32-HTTP-001 | Unauthenticated Configuration or Update Endpoints | ☐ |
| CPP-ESP32-HTTP-002 | Static API Tokens Compared with == | ☐ |
| CPP-ESP32-BUF-001 | Use of Unsafe C String Functions | ☐ |
| CPP-ESP32-BUF-002 | Parsing Variable-Length Input into Fixed Buffers | ☐ |
| CPP-ESP32-MQTT-001 | MQTT With Credentials Over Plaintext (Port 1883) | ☐ |
| CPP-ESP32-MQTT-002 | Overly Broad MQTT Subscriptions | ☐ |
| CPP-ESP32-JSON-001 | Unbounded DynamicJsonDocument | ☐ |
| CPP-ESP32-JSON-002 | Ignoring deserializeJson() Errors | ☐ |
| CPP-ESP32-WDT-001 | Disabling Hardware/Task Watchdog in Production | ☐ |
| CPP-ESP32-DEFAULT-001 | Shipping With Placeholder or Default Credentials | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
