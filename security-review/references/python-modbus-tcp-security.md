# Python Modbus TCP Security Reference Specification

## Overview

This specification defines rule-based security requirements for Python Modbus TCP clients implemented with `pymodbus` in a local-LAN environment talking to a Nibe S2125-12 heat pump over Modbus TCP.
It is intended as a machine-readable reference for an AI security review tool that audits Python scripts, with a focus on preventing misconfiguration, unsafe write operations, poor error handling, and excessive polling rather than defending against internet-wide attacks.
The document assumes a single-user Linux workstation on a private 192.168.x.x network where the heat pump's Modbus TCP interface is reachable only from trusted LAN segments.

**Scope:** This document covers security-pattern-related rules only. It does not cover Modbus register semantics, Nibe parameter values, heating curve mathematics, or product-specific operational details. Those topics are the responsibility of the application logic layer built on top of this client library.

## Context and Threat Model

- **Target device:** Nibe S2125-12 heat pump using the built-in Modbus TCP/IP interface described in Nibe's "MODBUS S-SERIES" documentation.[^1][^2]
- **Protocol:** Modbus TCP over port 502, with support for reading input/holding registers and writing holding registers.[^1]
- **Client stack:** Python `pymodbus` synchronous (`ModbusTcpClient`) or asynchronous (`AsyncModbusTcpClient`) clients.[^3]
- **Deployment:** Local LAN only, 10.x/172.16-31.x/192.168.x per Nibe's own documentation on allowed address ranges; Modbus/TCP over the open internet is explicitly warned against.[^1]
- **Primary risks:** Mis-addressed or out-of-range writes (setpoints, control flags), silent communication failures, denial-of-service by over-polling or connection storms, and bad decisions based on mis-decoded or unvalidated sensor data.
- **Out of scope:** Sophisticated remote adversaries on the public internet; the main assumption is a trusted home/OT LAN with minimal untrusted hosts.

Severity ratings in this specification are **calibrated to the local-LAN context** but each rule also gives a note on how severity changes if the Modbus device becomes reachable from untrusted networks.

## Severity Scale

Severity is expressed separately for:

- **Local-LAN context:** Single user, private 192.168.x.x LAN, no internet path to device.
- **Internet-exposed context:** Modbus TCP reachable from untrusted networks or multi-tenant hosts.

Scale:

- **Critical** – Likely device damage, safety risk, or trivial remote compromise.
- **High** – Serious malfunction, sustained denial-of-service, or easy abuse by any node with network access.
- **Medium** – Data integrity or reliability issues, or misbehavior requiring specific conditions.
- **Low** – Mostly maintainability, observability, or configuration hygiene issues.

## Severity Matrix: Local-LAN vs. Internet-Exposed

| Issue class | Local-LAN (single-user, private 192.168.x) | Internet-exposed or untrusted LAN |
|------------|--------------------------------------------|------------------------------------|
| Lack of Modbus auth/encryption | Low-Medium (depends on presence of other untrusted LAN devices) [design limitation] | Critical (trivial remote control and spying) [^4][^5][^6] |
| Unsafe write to control/setpoint registers | High (user error can damage equipment or comfort) | Critical (remote attacker can brick, overheat, or shut down) |
| No timeouts / bad reconnect logic | Medium (can hang script or overload device) | High (DoS by internet scanning or repeated failed connects) |
| No register/address validation | Medium-High (operator misconfiguration) | High (attackers can brute-force or corrupt more registers) |
| Mis-decoding values / no sanity checks | Medium (bad automation decisions, false alerts) | High (attackers may hide manipulation in noise) |
| No logging of writes | Medium (hard to debug issues) | High (hard to forensically analyze compromise) |
| Async concurrency misuse / race conditions | Medium (glitches, inconsistent writes) | High (attackers can trigger race-y behavior with crafted traffic) |

## Modbus Protocol Fundamentals and Security Limits

These rules describe inherent properties of Modbus TCP that the Python client cannot change.
They are mostly **design constraints**; in a pure local-LAN setting, they should inform network design rather than trigger code-level findings, but they become critical once the device is reachable from untrusted sources.

### PY-MODBUS-PRO-001 – Recognize Lack of Authentication/Encryption

**Description:** The tool must not expect Modbus TCP to provide authentication, authorization, or encryption; security must be enforced at the network level, not in the `pymodbus` client.

- **Background:** Traditional Modbus TCP has no built-in authentication, access control, or encryption; any host that can open a TCP connection to port 502 can issue read and write requests in cleartext.[^4][^5][^6]
- **Rule semantics:**
  - Do **not** flag absence of TLS, username/password, or tokens on standard `ModbusTcpClient` or `AsyncModbusTcpClient` usage, as Modbus TCP itself provides none.[^7][^3]
  - Instead, treat Modbus lack of auth/crypto as an **assumption to be documented** and highlight **network-level controls** in guidance.
- **Severity (local LAN):** Low – informational; real risk depends on whether untrusted devices share the same VLAN.
- **Severity (internet-exposed):** Critical – trivial remote manipulation of device state.

**Vulnerable pattern (misguided expectation of protocol security)**

```python
# WRONG mental model: comment suggests Modbus is "secure" by default
client = ModbusTcpClient("192.168.1.50", port=502)  # secure internal protocol, no auth needed
client.connect()
client.write_register(11, 1, slave=1)  # assumes only this script can talk to device
```

**Fixed pattern (explicitly acknowledge protocol limits)**

```python
# Correct mental model: Modbus TCP is insecure by design (no auth, no encryption)
# Rely on LAN isolation, firewall rules, Nibe IP restriction, and "reading only" mode where appropriate.
client = ModbusTcpClient("192.168.1.50", port=502, timeout=2.0)
if not client.connect():
    raise ConnectionError("Unable to connect to Nibe S2125 Modbus interface")

# Application treats any host on the LAN as potentially able to speak Modbus;
# write operations are tightly controlled elsewhere in code.
```

### PY-MODBUS-PRO-002 – Prefer Built-In Nibe IP Restriction and Read-Only Mode

**Description:** The client should assume the device's Modbus IP restrictions and read-only mode may be enabled and should respect them, using write operations only when necessary.

- **Background:** Nibe S-series allows configuring a **trusted IP address** and a **"Reading Modbus only"** mode in menu 7.5.9, and explicitly warns that Modbus/TCP over the open internet is "very risky and not recommended."[^1]
- **Rule semantics:**
  - Recommend enabling Nibe's IP restriction (single trusted IP) and read-only mode for monitoring-only scripts.
  - For mixed read/write scripts, require clear separation between read-only and write-capable modules.
- **Severity (local LAN):** Medium – misconfiguration can allow other LAN hosts to write registers.
- **Severity (internet-exposed):** High-Critical – IP restriction and read-only become essential safety controls.

**Vulnerable pattern**

```python
# Script runs on a laptop, but Nibe Modbus accepts any LAN IP and full read/write.
client = ModbusTcpClient("192.168.1.50", port=502)
client.connect()
# ... read and write freely, assuming no one else can interfere
```

**Fixed pattern (document and rely on device-side controls)**

```python
# Expectation: Nibe S-series is configured with:
# - Menu 7.5.9: "IP address restriction" set to this host's IP
# - "Reading Modbus only" for monitoring-only deployments when no writes are needed
client = ModbusTcpClient("192.168.1.50", port=502, timeout=2.0)
if not client.connect():
    raise ConnectionError("Cannot reach Nibe S2125 Modbus interface; check IP restriction settings")

# For a read-only monitoring script, never call write_* APIs.
result = client.read_input_registers(1475, count=1, slave=1)  # Return temperature BT3
```

## Write Operation Safety

These rules focus on protecting the Nibe S2125 from incorrect or unsafe writes via Modbus holding registers (FC03/FC06/FC16) and AUX functions.

### PY-MODBUS-WRT-001 – Prohibit Undocumented or Magic Register Writes

**Description:** The client must not write to Modbus registers whose meaning and valid ranges are not documented in a structured register map.

- **Background:** Nibe provides a detailed list of registers, including ID, type (input/holding), factor, and description (e.g., heating curve, degree minutes, supply temperature min/max).[^1]
- **Rule semantics:**
  - Any write to a literal register address (e.g., `client.write_register(63, value, slave=1)`) must reference a documented name and constraints from a configuration structure.
  - Disallow "magic numbers" for write addresses in code; instead, require a named constant or lookup from a loaded register map.
- **Severity (local LAN):** High – user error can set wrong parameter, leading to overheating, poor efficiency, or lockouts.
- **Severity (internet-exposed):** Critical – attacker can freely manipulate undocumented registers.

**Vulnerable pattern**

```python
# Magic register ID with no context - reviewer cannot know what 63 does
client.write_register(63, 750, slave=1)
```

**Fixed pattern**

```python
# Load Nibe S-series register map from a CSV exported on the device (menu 7.5.9)
REG_HEAT_CURVE = 26      # "Heating curve" (FC03 holding)
REG_HW_START = 59        # "Start temperature HW normal" (factor 10)

def write_register_safe(client, reg_id: int, value: int, *, name: str, min_val: int, max_val: int) -> None:
    if not (min_val <= value <= max_val):
        raise ValueError(f"{name} out of bounds: {value}")
    rr = client.write_register(reg_id, value, slave=1)
    if rr.isError():
        raise RuntimeError(f"Failed to write {name}: {rr}")

# Example: set HW start temperature to 45.0 C with factor 10
write_register_safe(client, REG_HW_START, 450, name="HW start temperature", min_val=300, max_val=600)
```

### PY-MODBUS-WRT-002 – Enforce Bounds Checking for Setpoints

**Description:** All writes to temperature, power, or control setpoints (including AUX bits) must validate the value against documented, device-safe ranges before sending the Modbus request.

- **Background:** Nibe registers such as `Start temperature HW normal` (ID 59), `Stop temperature HW normal` (ID 63), `Supply temp. min/max` (IDs 34 and 38), and AUX control registers (e.g., ID 2741) directly influence operating temperatures and compressor/additional heat behavior.[^1]
- **Rule semantics:**
  - Require explicit min/max bounds per register based on the register list or operator policy (e.g., domestic hot water 35-60 C).
  - Reject writes that exceed bounds even if the heat pump might clamp values internally.
- **Severity (local LAN):** High – mis-set setpoints can trigger high temperatures or unstable operation.
- **Severity (internet-exposed):** Critical – attacker can push extreme values repeatedly.

**Vulnerable pattern**

```python
# No bounds checking; user input is written directly
new_hw_start_c = float(input("Enter HW start temperature (C): "))
client.write_register(59, int(new_hw_start_c * 10), slave=1)
```

**Fixed pattern**

```python
HW_START_MIN_C = 35.0
HW_START_MAX_C = 60.0
REG_HW_START = 59

new_hw_start_c = float(input("Enter HW start temperature (C): "))
if not (HW_START_MIN_C <= new_hw_start_c <= HW_START_MAX_C):
    raise ValueError(f"HW start temperature must be between {HW_START_MIN_C} and {HW_START_MAX_C} C")

raw_value = int(round(new_hw_start_c * 10))  # factor 10 per Nibe docs
rr = client.write_register(REG_HW_START, raw_value, slave=1)
if rr.isError():
    raise RuntimeError(f"Modbus error while writing HW start: {rr}")
```

### PY-MODBUS-WRT-003 – Implement Write-Then-Verify Pattern

**Description:** Every safety-relevant write (temperatures, operating modes, AUX control bits) must be followed by a read-back and comparison to ensure the device accepted the intended value.

- **Background:** Nibe documentation notes that some values have factors, signedness, and type differences (s16/u16/u32) and that certain 32-bit registers must be read in reverse word order, which increases the risk of misinterpreting written values without read-back.[^1]
- **Rule semantics:**
  - For each write, perform a subsequent `read_holding_registers` (or appropriate function) of the same register(s) and assert equivalence after applying scaling.
  - Treat mismatched read-back as an error and log it.
- **Severity (local LAN):** Medium-High – prevents silent misconfiguration.
- **Severity (internet-exposed):** High – helps detect tampering or unexpected device behavior.

**Vulnerable pattern**

```python
client.write_register(26, 12, slave=1)  # heating curve, no verification
```

**Fixed pattern**

```python
def write_and_verify_register(client, reg_id: int, value: int, *, slave: int = 1) -> None:
    rr = client.write_register(reg_id, value, slave=slave)
    if rr.isError():
        raise RuntimeError(f"Write failed for register {reg_id}: {rr}")
    verify = client.read_holding_registers(reg_id, count=1, slave=slave)
    if verify.isError():
        raise RuntimeError(f"Verify read failed for register {reg_id}: {verify}")
    if not verify.registers or verify.registers != value:
        raise RuntimeError(f"Verify mismatch for register {reg_id}: wrote {value}, read {verify.registers}")

write_and_verify_register(client, 26, 12, slave=1)
```

### PY-MODBUS-WRT-004 – Provide Dry-Run / Confirmation Mode for Writes

**Description:** Scripts that support Modbus writes must offer a dry-run or confirmation mode that shows intended writes without sending them, especially for first-time or batch operations.

- **Background:** Because Modbus write packets are simple and unchecked, a typo in an address or value can have immediate effects on compressor operation or heating curves.[^5][^6]
- **Rule semantics:**
  - Require a configuration flag or command-line option such as `--dry-run`.
  - In dry-run mode, log the planned register writes with names, addresses, and values but skip sending `write_register` or `write_registers`.
- **Severity (local LAN):** Medium – human-factor safeguard.
- **Severity (internet-exposed):** High – also useful to test tooling without touching live devices.

**Vulnerable pattern**

```python
# Immediately applies configuration changes at startup
client.write_register(26, 10, slave=1)  # heating curve
client.write_register(34, 300, slave=1)  # min supply temp (30.0C)
```

**Fixed pattern**

```python
def apply_setpoint(client, reg_id: int, value: int, name: str, *, dry_run: bool = False) -> None:
    if dry_run:
        print(f"[DRY RUN] Would write {name} (reg {reg_id}) = {value}")
        return
    rr = client.write_register(reg_id, value, slave=1)
    if rr.isError():
        raise RuntimeError(f"Failed to write {name}: {rr}")

config = {"dry_run": True}
apply_setpoint(client, 26, 10, "heating curve", dry_run=config["dry_run"])
```

### PY-MODBUS-WRT-005 – Separate Read-Only and Write-Capable Scripts/Modules

**Description:** The architecture must clearly distinguish pure monitoring code (read-only) from write-capable code, ideally in separate modules or entry points.

- **Background:** Nibe documentation explicitly supports a "Reading Modbus only" mode and encourages safe remote control.[^1]
- **Rule semantics:**
  - The AI reviewer should treat any use of `write_register`, `write_registers`, or AUX controls as a **higher-risk profile** than read-only scripts.
  - Recommend separate entry points, such as `monitor.py` (reads only) and `control.py` (allows writes, with stronger review requirements).
- **Severity (local LAN):** Medium – reduces accidental use of write code for monitoring.
- **Severity (internet-exposed):** High – least-privilege separation becomes crucial.

**Vulnerable pattern**

```python
# Single script does both periodic monitoring and ad-hoc writes
client = ModbusTcpClient("192.168.1.50")
client.connect()

# monitoring loop
while True:
    temp = client.read_input_registers(1621, 1, slave=1)  # outdoor temp BT28
    # ...
    if some_condition():
        client.write_register(59, 500, slave=1)  # quietly modify HW start temp
```

**Fixed pattern**

```python
# monitor.py - read-only
client = ModbusTcpClient("192.168.1.50", timeout=2.0)
if not client.connect():
    raise ConnectionError("Cannot connect to Nibe S2125")

rr = client.read_input_registers(1621, 1, slave=1)  # outdoor temp BT28
# No write_* calls in this module

# control.py - write-capable, with extra safeguards
client = ModbusTcpClient("192.168.1.50", timeout=2.0)
if not client.connect():
    raise ConnectionError("Cannot connect to Nibe S2125")

# functions from previous WRT rules enforce bounds and verification
```

## Connection Management and Error Handling

Proper connection handling is critical to avoid hangs, incorrect assumptions about device state, and denial-of-service due to over-aggressive reconnect loops.

### PY-MODBUS-CON-001 – Always Check `connect()` and Handle Exceptions

**Description:** The script must check the result of `connect()` (sync) or catch exceptions from `await connect()` (async) before issuing Modbus requests.

- **Background:** `ModbusTcpClient.connect()` returns a boolean indicating whether a socket connection is established, while `AsyncModbusTcpClient.connect()` is an async method that raises an exception if connection cannot be made within the configured timeout.[^3]
- **Rule semantics:**
  - Flag code that ignores the return value of `connect()` for synchronous clients.
  - Flag async code that does not wrap `await client.connect()` in try/except.
- **Severity (local LAN):** Medium – can cause confusing behavior and spurious write attempts against an offline device.
- **Severity (internet-exposed):** High – repeated failed attempts may interact badly with firewalls or rate limits.

**Vulnerable pattern**

```python
client = ModbusTcpClient("192.168.1.50", port=502)
client.connect()  # return value ignored
result = client.read_input_registers(1475, 1, slave=1)
```

**Fixed pattern (sync)**

```python
client = ModbusTcpClient("192.168.1.50", port=502, timeout=3.0)
if not client.connect():
    raise ConnectionError("Unable to connect to Modbus server at 192.168.1.50:502")

result = client.read_input_registers(1475, 1, slave=1)
if result.isError():
    raise RuntimeError(f"Modbus error: {result}")
```

**Fixed pattern (async)**

```python
client = AsyncModbusTcpClient("192.168.1.50", port=502, timeout=3.0)

try:
    ok = await client.connect()
    if not ok:
        raise ConnectionError("AsyncModbusTcpClient.connect() returned False")
except ModbusException as exc:
    logger.error("Modbus connection failed: %s", exc)
    raise
```

### PY-MODBUS-CON-002 – Distinguish Modbus Exceptions from Transport Errors

**Description:** The script must differentiate between Modbus-level exception responses (e.g., illegal function/address) and transport-level errors (socket timeouts, disconnects) using `isError()` and proper exception handling.

- **Background:** `pymodbus` documentation states that simple client calls return a unified result, where Modbus device-reported problems are indicated via `rr.isError()`, while internal/transport problems raise `ModbusException` derivatives.[^3]
- **Rule semantics:**
  - Require a try/except `ModbusException` wrapper around client calls.
  - Within the success path, check `rr.isError()` and handle as a logical error.
- **Severity (local LAN):** Medium – prevents silently treating exception responses as valid data.
- **Severity (internet-exposed):** High – avoids misinterpreting hostile responses or DoS conditions as good data.

**Vulnerable pattern**

```python
rr = client.read_holding_registers(11, 1, slave=1)
# Directly uses rr.registers without checking for errors
print(rr.registers)
```

**Fixed pattern**

```python
from pymodbus import ModbusException

try:
    rr = client.read_holding_registers(11, 1, slave=1)
except ModbusException as exc:
    logger.error("Modbus transport error: %s", exc)
    raise

if rr.isError():  # device returned a Modbus exception
    logger.error("Modbus exception response: %s", rr)
    raise RuntimeError(f"Modbus exception for register 11: {rr}")

print(rr.registers)
```

### PY-MODBUS-CON-003 – Set Explicit Timeouts and Avoid Infinite Waits

**Description:** All clients must set explicit per-request timeouts, using the `timeout` parameter or global defaults, to avoid blocking indefinitely when the device stops responding.

- **Background:** `pymodbus` supports a `timeout` parameter (in seconds) for both sync and async clients; legacy examples and third-party posts show the use of `timeout` and `Defaults.Timeout` to control behavior.[^8][^3]
- **Rule semantics:**
  - Flag clients created without an explicit `timeout` argument and without adjusting `Defaults.Timeout`.
  - For async clients, also ensure that coroutines are awaited and not left pending.
- **Severity (local LAN):** Medium – scripts may hang on rare timeouts; can indirectly cause DoS of automation pipeline.
- **Severity (internet-exposed):** High – timeouts are critical to avoid resource exhaustion when internet scanning hits the device.

**Vulnerable pattern**

```python
client = ModbusTcpClient("192.168.1.50", port=502)  # timeout uses default (possibly large)
client.connect()
rr = client.read_input_registers(1475, 1, slave=1)  # may block a long time
```

**Fixed pattern**

```python
from pymodbus.constants import Defaults

Defaults.Timeout = 3  # optional global default for consistency
client = ModbusTcpClient("192.168.1.50", port=502, timeout=3.0)

if not client.connect():
    raise ConnectionError("Timeout connecting to Nibe S2125")

rr = client.read_input_registers(1475, 1, slave=1)
```

### PY-MODBUS-CON-004 – Avoid Aggressive Reconnect Loops

**Description:** Reconnection logic must back off appropriately and respect device limits to avoid flooding the Nibe S2125 with connection attempts.

- **Background:** Nibe's Modbus S-series documentation states that the device can handle **a maximum of 100 registers per second and 20 registers per query**, but does not specify a large connection table.[^1]
- **Rule semantics:**
  - Flag loops that repeatedly call `connect()` or recreate clients without a delay or with sub-second delays.
  - Recommend exponential backoff and a maximum retry count.
- **Severity (local LAN):** Medium-High – can starve the heat pump Modbus service and cause timeouts.
- **Severity (internet-exposed):** High – can contribute to DoS behavior if exposed to scanning.

**Vulnerable pattern**

```python
# Tight reconnect loop - no delay, no limit
while True:
    client = ModbusTcpClient("192.168.1.50", port=502)
    if client.connect():
        break
```

**Fixed pattern**

```python
import time

MAX_RETRIES = 5
BACKOFF_SECONDS = 5

for attempt in range(1, MAX_RETRIES + 1):
    client = ModbusTcpClient("192.168.1.50", port=502, timeout=3.0)
    if client.connect():
        break
    logger.warning("Modbus connect failed (attempt %d/%d), retrying in %ds", attempt, MAX_RETRIES, BACKOFF_SECONDS)
    time.sleep(BACKOFF_SECONDS)
else:
    raise ConnectionError("Unable to connect to Nibe S2125 after retries")
```

### PY-MODBUS-CON-005 – Ensure `close()` on All Code Paths

**Description:** The client must call `close()` on normal and exceptional paths to avoid leaving TCP connections half-open.

- **Background:** `pymodbus` documentation provides `close()` for sync and async clients; remark notes that only async TCP has automatic reconnect while synchronous clients do not.[^3]
- **Rule semantics:**
  - Require `try/finally` or context-manager-style wrappers to guarantee `close()`.
  - For async, require `await client.close()` where defined (or `client.close()` if non-async) in finally blocks.
- **Severity (local LAN):** Medium – Nibe has a finite connection table; leaked sockets can cause temporary denial of service.
- **Severity (internet-exposed):** High – leaked connections can drive resource exhaustion under attack.

**Vulnerable pattern**

```python
client = ModbusTcpClient("192.168.1.50")
client.connect()
rr = client.read_input_registers(1475, 1, slave=1)
# no client.close() - connection remains open until GC or program exit
```

**Fixed pattern (sync)**

```python
client = ModbusTcpClient("192.168.1.50", timeout=3.0)
try:
    if not client.connect():
        raise ConnectionError("Cannot connect to Nibe S2125")
    rr = client.read_input_registers(1475, 1, slave=1)
    # ... use rr
finally:
    client.close()
```

**Fixed pattern (async)**

```python
client = AsyncModbusTcpClient("192.168.1.50", timeout=3.0)

try:
    await client.connect()
    rr = await client.read_input_registers(1475, 1, slave=1)
finally:
    await client.close()
```

## Register Address Validation

These rules ensure that register addresses and unit IDs used in the client match Nibe's documented Modbus S-series registers and do not accept unvalidated values from configuration or user input.

### PY-MODBUS-REG-001 – Validate Register Addresses from Configuration

**Description:** Register addresses loaded from configuration files or user input must be validated against a known-safe range and/or whitelist derived from the Nibe register list.

- **Background:** Nibe's S-series Modbus documentation has explicit ranges and lists for S2125-related registers; for example, S2125/F2120 input registers around IDs 550-555 and 1475-1481, plus common registers such as ID 11 (degree minutes) and 1017 (calculated supply temperature).[^1]
- **Rule semantics:**
  - Any dynamic or configurable register address (e.g., from YAML, JSON, `.env`) must be checked against a known register set or numeric ranges defined in the exported CSV from menu 7.5.9.
- **Severity (local LAN):** Medium-High – sloppy configuration can target unintended registers.
- **Severity (internet-exposed):** High – attackers may influence configs or environment.

**Vulnerable pattern**

```python
# address read directly from config without validation
reg_id = int(config["target_register"])  # could be any 0-65535
client.write_register(reg_id, 1, slave=1)
```

**Fixed pattern**

```python
VALID_WRITABLE_REGS = {
    11: "Degree minutes",
    20: "Degree minutes cooling",
    26: "Heating curve",
    34: "Supply temp. min.",
    38: "Supply temp. max.",
    59: "Start temp HW normal",
    63: "Stop temp HW normal",
    # ... more from exported CSV
}

reg_id = int(config["target_register"])
if reg_id not in VALID_WRITABLE_REGS:
    raise ValueError(f"Register {reg_id} is not in allowed writable list for Nibe S2125")
```

### PY-MODBUS-REG-002 – Document and Avoid Off-by-One Addressing Errors

**Description:** The client must clearly document that it uses the exact register IDs from Nibe's list (which are already Modbus register IDs) and must not apply 0-based/1-based translation layers that could introduce off-by-one mistakes.

- **Background:** Many Modbus devices describe registers as 40001-based addresses; Nibe's S-series documentation lists register **IDs** (e.g., 1475, 1621) directly as Modbus register numbers, with function codes separately identified (FC04 input registers, FC03 holding registers). Community Home Assistant configs for Nibe S-series use the same IDs directly.[^9][^10][^1]
- **Rule semantics:**
  - Prohibit generic `+1` or `-1` adjustments applied to all addresses.
  - Require comments tying each register ID explicitly to the Nibe Modbus S-series document.
- **Severity (local LAN):** Medium – off-by-one can read/write wrong sensor or control register.
- **Severity (internet-exposed):** High – hostile actor could exploit confusion to hide manipulation.

**Vulnerable pattern**

```python
# Incorrectly assumes documentation is 1-based and subtracts 1
NIBE_OUTDOOR_TEMP = 1621  # from PDF, but mistakenly adjusted
raw = client.read_input_registers(NIBE_OUTDOOR_TEMP - 1, 1, slave=1)
```

**Fixed pattern**

```python
# Nibe S-series IDs are direct Modbus register numbers, no +1/-1 offset
REG_OUTDOOR_TEMP = 1621  # "Outdoor temperature (BT28)", FC04 input
raw = client.read_input_registers(REG_OUTDOOR_TEMP, count=1, slave=1)
```

### PY-MODBUS-REG-003 – Enforce Correct Unit ID (Slave ID)

**Description:** The client must explicitly specify the correct `slave` (unit ID) for each request, and must not default to broadcast (`slave=0`) or omit the unit ID when multiple logical slaves may exist.

- **Background:** `pymodbus` uses the `slave=` parameter to address logical devices; with TCP, a single IP may represent multiple logical slaves. Nibe's S-series Modbus S-series document shows register tables labeled `slave 1`, `slave 2` etc. for multi-compressor configurations.[^3][^1]
- **Rule semantics:**
  - Require an explicit `slave` argument in all client calls.
  - Prohibit `slave=0` (broadcast) in simple request calls against Nibe S-series.
- **Severity (local LAN):** Medium – wrong unit ID may silently read/write another logical device.
- **Severity (internet-exposed):** High – broadcast or wrong IDs complicate impact analysis.

**Vulnerable pattern**

```python
rr = client.read_input_registers(1475, 1)  # no slave specified; relies on default
```

**Fixed pattern**

```python
NIBE_UNIT_ID = 1  # typical single S2125 setup per documentation
rr = client.read_input_registers(1475, 1, slave=NIBE_UNIT_ID)
```

## Data Interpretation and Integrity

These rules ensure correct decoding of Modbus register values and sanity-checking sensor data before use.

### PY-MODBUS-DAT-001 – Use Correct Types, Factors, and Signedness

**Description:** The client must interpret register contents using the Nibe-provided factor, unit, and data type (s16/u16/u32, etc.) for each register.

- **Background:** Nibe's Modbus S-series register list specifies `Factor`, `Unit`, and `Size` (e.g., s16 with factor 10 for C) for each register (e.g., BT3 return temperature at ID 1475, outdoor temperature at 1621, compressor runtime as u32 with factor 10 h).[^1]
- **Rule semantics:**
  - Prohibit assuming all registers are plain 16-bit integers representing raw engineering values.
  - Require applying scaling (e.g., factor 10 for temperature) and signedness per register metadata.
- **Severity (local LAN):** Medium – mis-decoding leads to wrong monitoring and automation.
- **Severity (internet-exposed):** High – mis-decoding could help hide or misinterpret malicious changes.

**Vulnerable pattern**

```python
# Treats temperature as raw integer without scaling
rr = client.read_input_registers(1475, 1, slave=1)
return_temp_c = rr.registers  # actually factor 10 s16
```

**Fixed pattern**

```python
REG_RETURN_TEMP_BT3 = 1475  # s16, factor 10, unit C

rr = client.read_input_registers(REG_RETURN_TEMP_BT3, 1, slave=1)
if rr.isError() or not rr.registers:
    raise RuntimeError("Failed to read return temperature")

raw = rr.registers
# convert signed 16-bit with factor 10
if raw >= 0x8000:
    raw -= 0x10000
return_temp_c = raw / 10.0
```

### PY-MODBUS-DAT-002 – Use `BinaryPayloadDecoder` Correctly for 32/64-bit Values

**Description:** When decoding multi-register values (32/64-bit ints or floats, strings), the client must use `BinaryPayloadDecoder` (or `DATATYPE.convert_from_registers`) with explicit byte order and word order consistent with Nibe's Modbus implementation.

- **Background:** `pymodbus` provides `BinaryPayloadDecoder` with configurable `byteorder` and `wordorder` to handle devices that present 32/64-bit values in different orders; examples show needing to match device-specific conventions, and community issues highlight that Modbus does not standardize byte/word order for multi-register data.[^11][^12][^13]
- **Rule semantics:**
  - Require explicit endianness when decoding multi-register values.
  - For Nibe S-series, most S2125 registers are 16-bit; 32-bit values (e.g., run-time counters, energy meters) must be decoded with reference to Nibe docs and possibly tested empirically.
- **Severity (local LAN):** Medium – mis-decoding large counters or energy metrics impacts analytics.
- **Severity (internet-exposed):** Medium-High – incorrect decoding can conceal anomalies.

**Vulnerable pattern**

```python
# Naively cast two registers into a 32-bit int without defining endianness
rr = client.read_input_registers(1491, 2, slave=1)  # Total run time compressor (EP14) u32
raw_32 = (rr.registers << 16) | rr.registers[1]
```

**Fixed pattern**

```python
from pymodbus.constants import Endian
from pymodbus.payload import BinaryPayloadDecoder

REG_COMP_RUN_HOURS = 1491  # Total run time compressor EP14, u32, factor 10 h

rr = client.read_input_registers(REG_COMP_RUN_HOURS, 2, slave=1)
if rr.isError() or len(rr.registers) != 2:
    raise RuntimeError("Failed to read compressor run time")

decoder = BinaryPayloadDecoder.fromRegisters(
    rr.registers,
    byteorder=Endian.Big,
    wordorder=Endian.Big,
)
run_time_raw = decoder.decode_32bit_uint()
run_time_hours = run_time_raw / 10.0
```

### PY-MODBUS-DAT-003 – Apply Sanity Checks on Sensor Values

**Description:** The client must treat extreme or out-of-range values (e.g., 32767 C, negative temperatures beyond physical limits) as invalid data and avoid using them directly in automation decisions.

- **Background:** ICS and Modbus guidance highlight that register values may be garbage due to communication errors, mis-decoding, or device faults; ICS security best practices recommend range and reasonableness checks on process values.[^14][^15]
- **Rule semantics:**
  - Define acceptable ranges for key parameters (e.g., outdoor temperature between -40 and 60 C, refrigerant pressures in documented ranges) and discard or flag readings outside.
  - For obviously invalid sentinel values (e.g., 0x7FFF), log and skip rather than propagate.
- **Severity (local LAN):** Medium – prevents faulty automation or alerts.
- **Severity (internet-exposed):** High – attackers may spoof extreme or null values.

**Vulnerable pattern**

```python
# Uses any decoded value directly for control
return_temp_c = read_return_temp_c()
if return_temp_c > 80:
    trigger_emergency_shutdown()
```

**Fixed pattern**

```python
MIN_VALID_TEMP_C = -40.0
MAX_VALID_TEMP_C = 80.0

return_temp_c = read_return_temp_c()
if not (MIN_VALID_TEMP_C <= return_temp_c <= MAX_VALID_TEMP_C):
    logger.warning("Discarding unrealistic return temperature: %.1f C", return_temp_c)
else:
    if return_temp_c > 80.0:
        trigger_emergency_shutdown()
```

### PY-MODBUS-DAT-004 – Do Not Store Raw Registers as Final Sensor Data

**Description:** The client must convert raw 16/32-bit registers into engineering units with context before persisting or publishing them as telemetry.

- **Background:** Nibe register list shows factors and units for each signal; raw values are scaled, signed, or bit-coded depending on register. Storing only raw integers leads to ambiguous data.[^1]
- **Rule semantics:**
  - Disallow persisting bare `rr.registers` arrays as application-level sensor values.
  - Require naming and decoding into `temperature_c`, `pressure_bar`, etc.
- **Severity (local LAN):** Medium – complicates debugging and may lead to misinterpretation.
- **Severity (internet-exposed):** Medium – same, plus forensic analysis difficulty.

**Vulnerable pattern**

```python
rr = client.read_input_registers(1475, 1, slave=1)
db.insert({"timestamp": ts, "reg_1475_raw": rr.registers})
```

**Fixed pattern**

```python
rr = client.read_input_registers(1475, 1, slave=1)
raw = rr.registers
if raw >= 0x8000:
    raw -= 0x10000
return_temp_c = raw / 10.0

db.insert({
    "timestamp": ts,
    "return_temp_c": return_temp_c,
})
```

## Secrets and Configuration Management

These rules enforce good handling of configuration values (IP, port, unit ID, register map) without over-treating them as high-sensitivity secrets in a home LAN context.

### PY-MODBUS-CFG-001 – Externalize Modbus Connection Parameters

**Description:** The Modbus device IP, TCP port, and unit ID must not be hardcoded deep in the code; they should be configurable via environment variables or configuration files.

- **Background:** Nibe S-series allows configuring IP address restriction and network settings; host IPs may change, and multiple installs may exist. Externalized configuration also allows separation between staging and production.[^1]
- **Rule semantics:**
  - Flag direct literals like `ModbusTcpClient("192.168.1.50")` without any configuration wrapper.
  - Accept simple `.env`-style or YAML configuration for home use.
- **Severity (local LAN):** Low-Medium – mostly maintainability and risk of mis-targeting another device at a different IP.
- **Severity (internet-exposed):** Medium – externalized config still helpful, but IP itself is not secret.

**Vulnerable pattern**

```python
client = ModbusTcpClient("192.168.1.50", port=502)
```

**Fixed pattern**

```python
import os

MODBUS_HOST = os.getenv("MODBUS_HOST", "192.168.1.50")
MODBUS_PORT = int(os.getenv("MODBUS_PORT", "502"))
MODBUS_UNIT_ID = int(os.getenv("MODBUS_UNIT_ID", "1"))

client = ModbusTcpClient(MODBUS_HOST, port=MODBUS_PORT, timeout=3.0)
```

### PY-MODBUS-CFG-002 – Maintain a Central, Versioned Register Map

**Description:** The mapping from register ID to meaning, type, and scale must live in a single, version-controlled source (e.g., CSV, JSON, or Python module) rather than being duplicated across the codebase.

- **Background:** Nibe S-series devices can **export a CSV of all registers** from menu 7.5.9; community integrations (e.g., Home Assistant and openHAB) derive their mappings from such lists.[^10][^16][^1]
- **Rule semantics:**
  - Prohibit scattered numeric literals for register IDs.
  - Encourage a single `registers.py` or `registers.yaml` file containing all Nibe register definitions and metadata.
- **Severity (local LAN):** Medium – strong impact on maintainability and safety when updating firmware or register sets.
- **Severity (internet-exposed):** Medium – same concerns.

**Vulnerable pattern**

```python
# Many scattered literals
client.read_input_registers(1, 1, slave=1)      # BT1 outdoor
client.read_input_registers(39, 1, slave=1)     # BT25 external supply
client.read_input_registers(1475, 1, slave=1)   # BT3 return
```

**Fixed pattern**

```python
from nibe_s2125_registers import (
    REG_BT1_OUTDOOR,
    REG_BT25_EXTERNAL_SUPPLY,
    REG_BT3_RETURN,
)

client.read_input_registers(REG_BT1_OUTDOOR, 1, slave=1)
client.read_input_registers(REG_BT25_EXTERNAL_SUPPLY, 1, slave=1)
client.read_input_registers(REG_BT3_RETURN, 1, slave=1)
```

## Logging and Audit Trail

These rules focus on capturing enough information to debug unexpected heat-pump behavior without leaking excessive data in logs.

### PY-MODBUS-LOG-001 – Log All Write Operations with Context

**Description:** Every Modbus write to the Nibe device (including AUX functions) must be logged with timestamp, register ID, human-readable name, old value (if known), and new value.

- **Background:** ICS security guidance emphasizes reconstructability of control actions during incident analysis.[^15][^14]
- **Rule semantics:**
  - For each write operation, log to at least INFO level with contextual metadata.
  - Avoid logging full register dumps unless needed.
- **Severity (local LAN):** Medium – enables troubleshooting when device behavior changes.
- **Severity (internet-exposed):** High – crucial for forensics.

**Vulnerable pattern**

```python
client.write_register(59, 450, slave=1)  # no log entry
```

**Fixed pattern**

```python
logger.info("Writing HW start temperature (reg %d) to %d", 59, 450)
rr = client.write_register(59, 450, slave=1)
if rr.isError():
    logger.error("Failed to write HW start temperature: %s", rr)
```

### PY-MODBUS-LOG-002 – Avoid Excessive Raw Register Dumps

**Description:** The script must not routinely log full register arrays (e.g., 100+ registers per poll) at INFO or DEBUG in long-running operation.

- **Background:** While debugging, raw dumps are useful; in normal operation, they create large logs and may expose internal details unnecessarily, especially if the system is later hardened or multi-tenant.
- **Rule semantics:**
  - Allow targeted debug logs of small slices (e.g., 1-5 registers) or behind a `--debug` flag.
  - Discourage unconditional logging of entire register maps at high frequency.
- **Severity (local LAN):** Low-Medium – log bloat and disk usage.
- **Severity (internet-exposed):** Medium – logs may leak process state that aids attackers.

**Vulnerable pattern**

```python
rr = client.read_input_registers(1, 200, slave=1)
logger.debug("Full register dump: %s", rr.registers)
```

**Fixed pattern**

```python
if debug_enabled:
    rr = client.read_input_registers(1, 10, slave=1)
    logger.debug("Sample registers 1-10: %s", rr.registers)
```

### PY-MODBUS-LOG-003 – Log Decoded Values with Units

**Description:** Logs must include decoded engineering values and units, not just raw register integers.

- **Background:** Nibe's register definitions use standardized units (C, bar, Hz, %, kWh) with scale factors.[^1]
- **Rule semantics:**
  - Log values as, e.g., `return_temp_c=35.2` instead of `reg_1475=352`.
- **Severity (local LAN):** Low-Medium – improves readability and debugging.
- **Severity (internet-exposed):** Medium – still beneficial for analysis.

**Fixed pattern**

```python
logger.info(
    "Nibe S2125 temps: outdoor=%.1f C, return=%.1f C, condenser=%.1f C",
    outdoor_temp_c,
    return_temp_c,
    condenser_temp_c,
)
```

## Async `pymodbus` Specific Rules

These rules apply only when the script uses `AsyncModbusTcpClient` and `asyncio`.

### PY-MODBUS-ASY-001 – Serialize Concurrent Requests on a Single Client

**Description:** The async client must not be used concurrently by multiple tasks; calls must be serialized, or separate client instances must be used.

- **Background:** `pymodbus` documentation states that the client is **not thread-safe** and that async clients do not prevent semi-parallel calls; the application must ensure serialized access. Additionally, project discussions emphasize that multiple concurrent requests are not supported and that internal locking was added to guard against overlapping operations.[^17][^18][^3]
- **Rule semantics:**
  - Flag use of `asyncio.create_task` or multiple tasks calling client methods without a shared lock.
  - Recommend an `asyncio.Lock` around Modbus client calls.
- **Severity (local LAN):** Medium – race conditions can corrupt state or cause spurious errors.
- **Severity (internet-exposed):** High – concurrency bugs may amplify under scanning/DoS.

**Vulnerable pattern**

```python
client = AsyncModbusTcpClient("192.168.1.50")
await client.connect()

async def poll_temp():
    return await client.read_input_registers(1621, 1, slave=1)

async def poll_pressure():
    return await client.read_input_registers(550, 1, slave=1)

# Launched concurrently without synchronization
asyncio.create_task(poll_temp())
asyncio.create_task(poll_pressure())
```

**Fixed pattern**

```python
client = AsyncModbusTcpClient("192.168.1.50", timeout=3.0)
await client.connect()
client_lock = asyncio.Lock()

async def read_register(address: int, count: int = 1, slave: int = 1):
    async with client_lock:
        rr = await client.read_input_registers(address, count, slave=slave)
        if rr.isError():
            raise RuntimeError(f"Modbus error for address {address}: {rr}")
        return rr

# Tasks call read_register, which serializes access
```

### PY-MODBUS-ASY-002 – Handle Exceptions in Background Tasks

**Description:** Async Modbus loops must catch and log exceptions inside tasks; unhandled exceptions must not silently kill the polling or control loop.

- **Background:** In `asyncio`, an unhandled exception in a task can stop that task while the event loop continues, leading to silently stopped polling or control.
- **Rule semantics:**
  - Require `try/except` blocks inside any long-running Modbus polling coroutine.
  - Log and optionally attempt reconnection on exceptions.
- **Severity (local LAN):** Medium – avoids silent loss of monitoring.
- **Severity (internet-exposed):** High – ensures visibility under error conditions.

**Vulnerable pattern**

```python
async def poll_loop():
    while True:
        rr = await client.read_input_registers(1621, 1, slave=1)
        process(rr)
        await asyncio.sleep(10)

asyncio.create_task(poll_loop())
```

**Fixed pattern**

```python
async def poll_loop():
    while True:
        try:
            rr = await client.read_input_registers(1621, 1, slave=1)
            if rr.isError():
                logger.error("Modbus exception in poll_loop: %s", rr)
            else:
                process(rr)
        except ModbusException as exc:
            logger.error("Transport error in poll_loop: %s", exc)
            # Optionally trigger reconnection logic here
        await asyncio.sleep(10)

asyncio.create_task(poll_loop())
```

### PY-MODBUS-ASY-003 – Ensure Proper Async Cleanup (`await close()`)

**Description:** Async Modbus clients must be cleanly closed using `await client.close()` in shutdown or exception handlers.

- **Background:** `AsyncModbusTcpClient` exposes an async `connect()` and a `close(reconnect=False)` method; proper cleanup avoids resource leaks.[^3]
- **Rule semantics:**
  - Require `await client.close()` (or `client.close()` if non-async) in `finally` blocks.
- **Severity (local LAN):** Medium – same as CON-005.
- **Severity (internet-exposed):** High – resource exhaustion under load.

**Fixed pattern**

```python
client = AsyncModbusTcpClient("192.168.1.50", timeout=3.0)

try:
    await client.connect()
    # ... operations ...
finally:
    await client.close()
```

## Defense-in-Depth for Industrial Devices (Nibe S2125 Focus)

These rules describe measures outside the Python script but relevant to how severity is interpreted.

### PY-MODBUS-DEF-001 – Enforce Network Segmentation and Firewalling

**Description:** The AI tool should recommend that the Nibe S2125 Modbus TCP interface be placed on a dedicated VLAN or OT subnet with firewall rules allowing only the automation host to connect.

- **Background:** ICS security standards like NIST SP 800-82 and IEC 62443 recommend network zoning and conduits, restricting ICS protocols such as Modbus to specific OT networks and disallowing internet access.[^19][^20][^15]
- **Severity (local LAN):** Medium – segmentation protects against rogue devices on Wi-Fi or guest networks.
- **Severity (internet-exposed):** Critical – segmentation is mandatory.

### PY-MODBUS-DEF-002 – Use Nibe Modbus IP Restriction and Read-Only Mode

Already covered in PRO-002; for defense-in-depth, the AI tool should highlight if code is read-only and encourage enabling "Reading Modbus only" and IP restriction in the device configuration.[^1]

### PY-MODBUS-DEF-003 – Adhere to Nibe's Polling Limits (100 Registers/s, 20 per Query)

**Description:** Polling loops must respect Nibe's documented limit of **max 100 registers per second and 20 registers per query** to avoid overloading the Modbus server.[^1]

- **Rule semantics:**
  - Flag any script that reads more than 20 registers in a single call.
  - Encourage limiting total read volume to no more than 100 registers per second across all requests.
- **Severity (local LAN):** Medium-High – excessive polling can cause slowdowns and failures.
- **Severity (internet-exposed):** High – DoS risk is higher.

**Vulnerable pattern**

```python
# Reads 200 registers every second, violating Nibe limits
while True:
    rr = client.read_input_registers(1, 200, slave=1)
    process(rr)
    time.sleep(1)
```

**Fixed pattern**

```python
# Read in batches of max 20 registers, with sleep to stay under 100 registers/s
while True:
    for start in range(0, 200, 20):
        rr = client.read_input_registers(start, 20, slave=1)
        process(rr)
    time.sleep(2)  # 200 registers / 2s = 100 registers/s
```

***

## Sources

- Nibe MODBUS S-SERIES documentation – Nibe S-series built-in Modbus TCP/IP interface, register lists, IP restriction, and polling limits.[^1]
- pymodbus client documentation – Synchronous and asynchronous Modbus TCP client usage, connection handling, BinaryPayloadDecoder, and exception types.[^3]
- Modbus Security overview – Lack of authentication, encryption, and access control in Modbus TCP.[^4][^5][^6]
- OT Security for Modbus – Industrial control system security considerations for Modbus deployments.[^5][^6]
- pymodbus timeout patterns – Community examples of timeout configuration for Modbus TCP clients.[^8]
- Nibe S-series Home Assistant community integrations – Community-derived register mappings and addressing conventions.[^9][^10]
- Modbus payload decoding – BinaryPayloadDecoder usage, endianness, and word order for multi-register values.[^11][^12][^13]
- ICS Security best practices – NIST SP 800-82 and ICS-CERT guidance on Modbus security, range checks, and logging.[^14][^15]
- ICS/CIS security benchmarks – Defense-in-depth recommendations for industrial control system networks.[^19][^20]
- Modbus concurrency discussions – pymodbus async client thread-safety and locking considerations.[^17][^18]

## Rule Checklist — Did you check all of these?

Before finalizing the report, verify each rule was considered:

| Rule-ID | Topic | Checked? |
|---|---|---|
| PY-MODBUS-PRO-001 | No authentication/encryption awareness | ☐ |
| PY-MODBUS-PRO-002 | Prefer built-in IP restriction/read-only | ☐ |
| PY-MODBUS-WRT-001 | No undocumented register writes | ☐ |
| PY-MODBUS-WRT-002 | Bounds checking for setpoints | ☐ |
| PY-MODBUS-WRT-003 | Write-then-verify pattern | ☐ |
| PY-MODBUS-WRT-004 | Dry-run/confirmation mode for writes | ☐ |
| PY-MODBUS-WRT-005 | Separate read-only and write scripts | ☐ |
| PY-MODBUS-CON-001 | Check connect() and handle exceptions | ☐ |
| PY-MODBUS-CON-002 | Distinguish Modbus vs transport errors | ☐ |
| PY-MODBUS-CON-003 | Explicit timeouts, no infinite waits | ☐ |
| PY-MODBUS-CON-004 | No aggressive reconnect loops | ☐ |
| PY-MODBUS-CON-005 | close() on all code paths | ☐ |
| PY-MODBUS-REG-001 | Validate register addresses from config | ☐ |
| PY-MODBUS-REG-002 | Document off-by-one addressing | ☐ |
| PY-MODBUS-REG-003 | Enforce correct unit ID | ☐ |
| PY-MODBUS-DAT-001 | Correct types, factors, signedness | ☐ |
| PY-MODBUS-DAT-002 | BinaryPayloadDecoder for 32/64-bit | ☐ |
| PY-MODBUS-DAT-003 | Sanity checks on sensor values | ☐ |
| PY-MODBUS-DAT-004 | No raw registers as final data | ☐ |
| PY-MODBUS-CFG-001 | Externalize connection parameters | ☐ |
| PY-MODBUS-CFG-002 | Central versioned register map | ☐ |
| PY-MODBUS-LOG-001 | Log all write operations | ☐ |
| PY-MODBUS-LOG-002 | No excessive raw register dumps | ☐ |
| PY-MODBUS-LOG-003 | Log decoded values with units | ☐ |
| PY-MODBUS-ASY-001 | Serialize concurrent requests | ☐ |
| PY-MODBUS-ASY-002 | Handle exceptions in background tasks | ☐ |
| PY-MODBUS-ASY-003 | Proper async cleanup | ☐ |
| PY-MODBUS-DEF-001 | Network segmentation and firewalling | ☐ |
| PY-MODBUS-DEF-002 | Nibe IP restriction and read-only mode | ☐ |
| PY-MODBUS-DEF-003 | Nibe polling limits | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
