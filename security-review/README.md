# Security Review Skill

A structured, rule-based security review skill for self-hosted Home Assistant setups,
ESP32 firmware, Python backends, and related home automation stacks.
14 reference files, 256 rules, calibrated for local LAN threat models — not worst-case internet scenarios.

---

## Concept

Security reviews work best with **redundancy**. This skill is designed for two usage patterns:

### Pattern 1 — Single Model (Claude only)
Claude reads the skill, identifies the relevant reference files, and produces a structured report.
Works well for quick reviews and passive monitoring during development.

```
Claude → reads SKILL.md → loads relevant references → produces report
```

### Pattern 2 — Multi-Model Review (recommended for critical code)
Two fast, cheap models review independently. Claude evaluates and consolidates findings.
This catches more issues because models have different attention patterns and blind spots.

```
Minimax M2.5  →  findings A  ─┐
                               ├→  Claude evaluates → final report
Kimi K2.5     →  findings B  ─┘
```

**Real-world cost example** (FastAPI backend + React frontend, ~800 lines of code):
- Kimi K2.5: 52s, ~$0.05
- Minimax M2.5: 3m 37s, ~$0.15
- **Total: ~$0.20** for an independent dual-model review

For a single Python script, costs are a fraction of that.

---

## Installation

### Option A — Global (recommended)
Copy the skill to your opencode skills directory:

```bash
cp -r security-review/ ~/.config/opencode/skills/security-review/
```

Invoke in opencode with:
```
/security-review
```

### Option B — Local (per project)
Keep `security-review/` in your project root and reference it manually:

```
Read security-review/SKILL.md and perform a security review of <file>.
```

---

## Usage

### Quick review (single file)
```
Perform a security review of scripts/my_script.py
```

### Full project audit
```
Perform a full security audit of this project.
Write the report to security_review_report.md
```

> **Tip:** Use absolute paths in your prompt if the model's working directory
> might differ from the project root — relative paths can cause file-not-found errors.

### Multi-model review
1. Send the same prompt to Minimax M2.5 and Kimi K2.5 separately
2. Collect both reports
3. Ask Claude: *"Compare these two security reports and consolidate findings. Flag anything one model found that the other missed."*

### Passive monitoring (during development)
The skill's passive mode flags critical issues while you work — no explicit invocation needed.
Claude will interrupt if it spots hardcoded credentials, unsafe deserialization, or dangerous execution patterns.

---

## Reference Files — 14 Specs across 3 Clusters

### Cluster 1 — Python Tools & Local Automation
Python CLI scripts, data processing, local automation.

| File | Rules | Primary Use |
|---|---|---|
| `python-general-cli-security.md` | 9 | CLI data processing scripts |
| `python-xml-lxml-security.md` | 13 | XML/config file parsing |
| `python-http-client-cli-security.md` | 10 | Scripts using requests/httpx |
| `python-modbus-tcp-security.md` | 30 | Modbus TCP clients (heat pump, PLC) |

### Cluster 2 — HAOS Add-ons / Self-Hosted Services
Web backends, frontends, containers, automation workflows, HA configuration.

| File | Rules | Primary Use |
|---|---|---|
| `python-fastapi-security.md` | 8 | HAOS Add-on backends |
| `typescript-react-security.md` | 9 | Add-on frontends, React/TS SPAs |
| `bash-general-cli-security.md` | 28 | Shell scripts, key rotation, CI |
| `docker-compose-security.md` | 35 | Containerized HAOS Add-ons |
| `yaml-homeassistant-security.md` | 8 | configuration.yaml, automations, blueprints |
| `homeassistant-integration-security.md` | 10 | Custom components, shell_command, REST |
| `n8n-workflow-security.md` | 28 | n8n workflow automation (self-hosted) |
| `postgresql-general-db-security.md` | 37 | All projects with PostgreSQL |

### Cluster 3 — ESP / IoT
Embedded firmware and ESPHome device configuration.

| File | Rules | Primary Use |
|---|---|---|
| `esphome-yaml-security.md` | 15 | ESPHome devices in HAOS context |
| `cpp-esp32-security.md` | 17 | ESP32 firmware (PlatformIO/Arduino) |

**Total: 14 reference files, 256 rules**

---

## Threat Model Philosophy

The skill calibrates severity to deployment context — not worst-case internet scenarios.

A path traversal finding in a local CLI tool is **Low** severity.
The same finding in a publicly exposed API is **High**.

This means findings are actionable, not noisy. The skill will not recommend
CSRF protection for a script that has no web interface.

---

## Project Initialization

New to this repo? Use the init guide to set up your project:

```
Read templates/claude_init_guide.md and initialize this project.
```

Claude will ask 4 questions and generate a personalized `CLAUDE.md` for your project —
including proactive security rules, agent boundaries, and skill invocation instructions.

---

## Report Format

Every security review produces:

1. **Executive Summary** — threat model, deployment context, finding counts by severity
2. **Findings by severity** — Critical / High / Medium / Low / Info
3. **Rule Checklist** — explicit confirmation that every relevant rule was checked
4. **N/A Section** — rules that don't apply, with reasons

After the report: Claude stops and waits. No automatic fixes.
Fixes are applied one finding at a time, on explicit request.
