# Security Review Skill

Ein strukturierter, regelbasierter Security Review Skill für selbst gehostete Home Assistant Setups,
ESP32 Firmware, Python Backends und verwandte Home-Automation-Stacks.
14 Referenzdateien, 256 Regeln, kalibriert für lokale LAN threat models — nicht für Worst-Case-Internet-Szenarien.

---

## Konzept

Security Reviews funktionieren am besten mit **Redundanz**. Dieser Skill ist für zwei Nutzungsmuster konzipiert:

### Muster 1 — Einzelnes Modell (nur Claude)
Claude liest den Skill, identifiziert die relevanten Referenzdateien und erstellt einen strukturierten Bericht.
Funktioniert gut für schnelle Reviews und passives Monitoring während der Entwicklung.

```
Claude → liest SKILL.md → lädt relevante Referenzen → erstellt Bericht
```

### Muster 2 — Multi-Modell Review (empfohlen für kritischen Code)
Zwei schnelle, günstige Modelle reviewen unabhängig. Claude bewertet und konsolidiert die Ergebnisse.
Das fängt mehr Probleme ab, weil Modelle unterschiedliche Aufmerksamkeitsmuster und Blind Spots haben.

```
Minimax M2.5  →  Befunde A  ─┐
                              ├→  Claude bewertet → finaler Bericht
Kimi K2.5     →  Befunde B  ─┘
```

**Real-World-Kostenbeispiel** (FastAPI Backend + React Frontend, ~800 Zeilen Code):
- Kimi K2.5: 52s, ~$0.05
- Minimax M2.5: 3m 37s, ~$0.15
- **Gesamt: ~$0.20** für einen unabhängigen Dual-Modell Review

Für ein einzelnes Python-Skript sind die Kosten ein Bruchteil davon.

---

## Installation

### Option A — Global (empfohlen)
Kopiere den Skill in dein opencode Skills-Verzeichnis:

```bash
cp -r security-review/ ~/.config/opencode/skills/security-review/
```

Aufruf in opencode mit:
```
/security-review
```

### Option B — Lokal (pro Projekt)
Behalte `security-review/` im Root deines Projekts und referenziere ihn manuell:

```
Read security-review/SKILL.md and perform a security review of <file>.
```

---

## Nutzung

### Schneller Review (einzelne Datei)
```
Perform a security review of scripts/my_script.py
```

### Vollständiges Projekt-Audit
```
Perform a full security audit of this project.
Write the report to security_review_report.md
```

> **Tipp:** Verwende absolute Pfade in deinem Prompt, falls das Arbeitsverzeichnis des Modells
> vom Projekt-Root abweichen könnte — relative Pfade können zu File-Not-Found-Fehlern führen.

### Multi-Modell Review
1. Sende denselben Prompt separat an Minimax M2.5 und Kimi K2.5
2. Sammle beide Berichte
3. Frage Claude: *"Compare these two security reports and consolidate findings. Flag anything one model found that the other missed."*

### Passives Monitoring (während der Entwicklung)
Der Passive Mode des Skills markiert kritische Probleme, während du arbeitest — kein expliziter Aufruf nötig.
Claude unterbricht, wenn er hardcodierte Credentials, unsichere Deserialisierung oder gefährliche Ausführungsmuster entdeckt.

---

## Referenzdateien — 14 Specs in 3 Clustern

### Cluster 1 — Python Tools & Lokale Automation
Python CLI-Skripte, Datenverarbeitung, lokale Automation.

| Datei | Regeln | Primärer Einsatzzweck |
|---|---|---|
| `python-general-cli-security.md` | 9 | CLI-Datenverarbeitungsskripte |
| `python-xml-lxml-security.md` | 13 | XML/Konfigurationsdatei-Parsing |
| `python-http-client-cli-security.md` | 10 | Skripte mit requests/httpx |
| `python-modbus-tcp-security.md` | 30 | Modbus TCP Clients (Wärmepumpe, SPS) |

### Cluster 2 — HAOS Add-ons / Selbst gehostete Services
Web Backends, Frontends, Container, Automation Workflows, HA Konfiguration.

| Datei | Regeln | Primärer Einsatzzweck |
|---|---|---|
| `python-fastapi-security.md` | 8 | HAOS Add-on Backends |
| `typescript-react-security.md` | 9 | Add-on Frontends, React/TS SPAs |
| `bash-general-cli-security.md` | 28 | Shell-Skripte, Key Rotation, CI |
| `docker-compose-security.md` | 35 | Containerisierte HAOS Add-ons |
| `yaml-homeassistant-security.md` | 8 | configuration.yaml, Automations, Blueprints |
| `homeassistant-integration-security.md` | 10 | Custom Components, shell_command, REST |
| `n8n-workflow-security.md` | 28 | n8n Workflow Automation (self-hosted) |
| `postgresql-general-db-security.md` | 37 | Alle Projekte mit PostgreSQL |

### Cluster 3 — ESP / IoT
Embedded Firmware und ESPHome Gerätekonfiguration.

| Datei | Regeln | Primärer Einsatzzweck |
|---|---|---|
| `esphome-yaml-security.md` | 15 | ESPHome Geräte im HAOS Kontext |
| `cpp-esp32-security.md` | 17 | ESP32 Firmware (PlatformIO/Arduino) |

**Gesamt: 14 Referenzdateien, 256 Regeln**

---

## Threat Model Philosophie

Der Skill kalibriert die Schwere nach Deployment-Kontext — nicht nach Worst-Case-Internet-Szenarien.

Ein Path-Traversal-Befund in einem lokalen CLI-Tool hat **Low** Schwere.
Derselbe Befund in einer öffentlich zugänglichen API ist **High**.

Das bedeutet, die Befunde sind handlungsorientiert und ohne falschen Alarm. Der Skill wird nicht
CSRF-Schutz für ein Skript empfehlen, das keine Webschnittstelle hat.

---

## Projektinitialisierung

Neu in diesem Repo? Nutze die Init-Anleitung, um dein Projekt einzurichten:

```
Read templates/claude_init_guide.md and initialize this project.
```

Claude stellt 4 Fragen und generiert ein personalisiertes `CLAUDE.md` für dein Projekt —
inklusive proaktiver Security-Regeln, Agent-Grenzen und Skill-Aufruf-Anweisungen.

---

## Berichtsformat

Jeder Security Review erzeugt:

1. **Executive Summary** — threat model, Deployment-Kontext, Befundanzahl nach Schwere
2. **Befunde nach Schwere** — Critical / High / Medium / Low / Info
3. **Rule Checklist** — explizite Bestätigung, dass jede relevante Regel geprüft wurde
4. **N/A Section** — Regeln, die nicht zutreffen, mit Begründung

Nach dem Bericht: Claude stoppt und wartet. Keine automatischen Fixes.
Fixes werden ein Befund nach dem anderen auf explizite Anfrage angewendet.
