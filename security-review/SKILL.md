---
name: "security-review"
author: "MA1503"
description: "Perform language and framework specific security best-practice reviews and suggest improvements. Trigger only when the user explicitly requests security best practices guidance, a security review/report, or secure-by-default coding help. Trigger only for supported languages/stacks (python, bash, docker-compose, modbus, n8n, postgresql, typescript/react, homeassistant, esphome yaml, c++/arduino/esp32). Do not trigger for general code review, debugging, or non-security tasks."
---

# Security Best Practices

## Overview

This skill provides a description of how to identify the language and frameworks used by the current context, and then to load information from this skill's references directory about the security best practices for this language and/or frameworks.

This information, if present, can be used to write new secure by default code, or to passively detect major issues within existing code, or (if requested by the user) provide a vulnerability report and suggest fixes.

## Supported Stacks

The following languages, frameworks, and stacks are supported by this skill:

- Python (CLI tools, data processing, Modbus TCP clients, FastAPI backends)
- TypeScript / React (SPAs, frontend hooks, local storage, XSS vectors)
- Bash (shell scripts, CI/CD automation)
- Docker Compose (containerized deployments, Home Assistant add-ons)
- n8n (workflow automation)
- PostgreSQL (database backends)
- YAML (Home Assistant configuration, automations, blueprints, secrets.yaml)
- Home Assistant integrations (custom components, REST API scripts, webhooks, shell_command, python_script)
- ESPHome YAML (ESP32/ESP8266 device configurations, OTA, native API, MQTT, web server)
- C++ / Arduino / PlatformIO (ESP32/ESP8266 firmware, credentials, TLS, OTA, buffer safety)

## Workflow

### Step 0a: Project Context Discovery (MANDATORY — do this FIRST)

Before assessing the threat model, read the project's architecture documentation so you understand deployment phases, stack layers, and scope boundaries.

1. If a `CLAUDE.md` exists in the project root, **read it first**. It contains authoritative information about the project's phases (e.g., Phase 1 CLI vs Phase 2 REST API), directory structure, and which components belong to which deployment layer.
2. If no `CLAUDE.md` exists, check for `README.md` or `docs/` for equivalent context.
3. If the project has **multiple deployment phases or layers** (e.g., a standalone CLI tool AND a Docker/API stack), you MUST ask the user which layer to review before proceeding. Do not assume scope — the threat models differ fundamentally between a local CLI tool and a network-exposed API.

Only after completing Step 0a, proceed to the threat model assessment below.

---

### Step 0: Threat Model Assessment (MANDATORY — do this BEFORE any findings)

Before writing any findings, you MUST determine the **deployment context** and **threat model** of the code under review. This step is critical because the same code pattern has very different severity depending on how it is deployed.

Determine and document in the report's executive summary:

1. **Deployment type:** Is this a local CLI tool, a library, a web service/API, a background worker, or a containerized microservice?
2. **Trust boundary:** Who controls the input? The local user (shell access), an authenticated API caller, or untrusted internet users?
3. **Network exposure:** Is the code reachable from the network, or is it local-only?
4. **Data sensitivity:** What data does the code process? Is it user-controlled or operator-controlled?

**Self-hosted / Home Assistant threat model:**

Many projects reviewed with this skill run on **single-user Linux hosts** (e.g., Home Assistant OS, Raspberry Pi, NUC) with Docker containers whose ports are bound to `127.0.0.1` or the local network only. This defines the threat model as **local privilege escalation / container escape / insider threat** — NOT public internet exposure.

- Containers typically do not receive traffic from the internet.
- The primary attack surface is local: a malicious add-on, a compromised container, or a misconfigured Docker Compose file.
- Infrastructure files (`docker-compose.yml`, `.env`) are explicitly in scope for infrastructure security reviews.

If the project matches this deployment pattern, calibrate all findings accordingly. If the project IS internet-exposed (e.g., a public API, a cloud service), use standard web threat models instead.

**Severity calibration rules based on threat model:**

- **Local CLI tools** (user has shell access): The user can already read/write files and execute commands. Therefore:
  - Path traversal on input files is **Low** (not High/Critical) — the user can already `cat` any file
  - Rate limiting is **not applicable** — there is no network endpoint to rate-limit
  - SSRF is **not applicable** unless the tool makes outbound network requests with user-controlled URLs
  - File overwrite race conditions (TOCTOU) are **Low** unless the tool runs as a privileged daemon
  - Focus severity on: unsafe deserialization, code injection (eval/exec), XML parser hardening (defense-in-depth), and issues that matter when the tool is used in automated pipelines with less-trusted input

- **Libraries/packages:** Focus on API safety, input validation at public interfaces, and safe defaults. The consumer may pass untrusted data.

- **Web services/APIs:** Full web threat model applies (OWASP Top 10, SSRF, CSRF, auth, rate limiting, etc.)

- **Containerized/pipeline tools:** Intermediate model — the operator is trusted but input files may come from external sources. Path validation and XML hardening become **Medium**.

**IMPORTANT:** Do NOT apply web-application threat models to local CLI tools. Do NOT recommend rate limiting, CSRF protection, or SSRF mitigations for tools that have no network interface. Severity ratings MUST match the actual deployment context, not a hypothetical worst case.

### Step 1: Scope the Review — Identify Code Files ONLY

**BEFORE reading any files, determine which files are in scope.**

Security reviews apply to **code files only** — files that contain executable logic, configuration, or secrets. Do NOT read data files processed by the tool.

**In scope (read these):**
- Source code: `.py`, `.js`, `.ts`, `.go`, `.rb`, `.java`, `.sh`, `.bash`
- Configuration: `.json` (config/mapping files, NOT data output), `.yaml`/`.yml`, `.toml`, `.ini`, `.env`, `.env.example`
- Infrastructure: `Dockerfile`, `docker-compose.yml`, SQL migration files
- Build/package files: `pyproject.toml`, `requirements.txt`, `package.json`, `go.mod`

**Infrastructure scope (for self-hosted / containerized projects):**
- `docker-compose.yml` — container configuration, port bindings, volume mounts, capability grants
- `.env` files — secrets and environment configuration
- `Dockerfile` — image build instructions, user configuration, base images

**Out of scope (do NOT read these):**
- Data files processed by the tool: `.xml` (input data), `.csv`, `.xlsx`, binary files, images
- Generated output files in `output/`, `dist/`, `build/` directories
- Test fixtures and sample data files
- Lock files: `package-lock.json`, `poetry.lock`, `yarn.lock` (unless specifically checking for vulnerable dependencies)

**Rule:** If a file is an INPUT to the tool being reviewed (i.e., the tool reads and processes it), do NOT read it as part of the security review. You are reviewing the code that processes data, not the data itself.

**Scope boundary rule:** If the project has multiple deployment layers (e.g., Phase 1 CLI tool + Phase 2 Docker/API infrastructure), focus the review on the layer relevant to the user's request. Do NOT expand scope to infrastructure configuration (`.env`, `docker-compose.yml`, shell scripts) unless the user explicitly requests an infrastructure review. If you notice a potential issue in an out-of-scope layer, you MAY add a one-line note at the end — but do NOT rate it as a finding or include it in the findings count.

If in doubt: list the files you plan to read and their purpose BEFORE reading them.

### Step 1b: Select Reference Files — Load Only What Matches the Stack

**Step 1: Identify the stack.**

List all languages, frameworks, and deployment components present in the code under review:
- Languages: Python, TypeScript, Bash, …
- Frameworks: FastAPI, React, SQLAlchemy, …
- Deployment: Docker, Docker Compose, Home Assistant add-on, …

**Step 2: Map stack to reference files.**

List the available reference files in this skill's `references/` directory. For each file, decide:
- **LOAD** — the technology is present in the code under review
- **SKIP** — the technology is NOT present (state the reason in one line)

Example for a FastAPI + React + Docker project:
```
LOAD  python-fastapi-security.md        — FastAPI backend present
LOAD  typescript-react-security.md      — React frontend present
LOAD  docker-compose-security.md        — docker-compose.yml present
LOAD  bash-general-cli-security.md      — run.sh present
LOAD  yaml-homeassistant-security.md    — config.yaml present
LOAD  homeassistant-integration-security.md — HA add-on context
SKIP  postgresql-general-db-security.md — uses SQLite, not PostgreSQL
SKIP  python-modbus-tcp-security.md     — no Modbus in this project
SKIP  n8n-workflow-security.md          — no n8n in this project
SKIP  python-xml-lxml-security.md       — no XML processing found
SKIP  python-http-client-cli-security.md — no outbound HTTP client found
```

**Load at most 6–8 reference files.** If the stack is small, load fewer.
If you are unsure whether a technology is present, check first (grep/glob) before loading.

**Step 3: Load and apply each selected reference file.**

For each LOADED reference file, go through it section by section and explicitly check every rule against the code under review. Do not skim. For each rule ask: "does the code violate this?" Record violations as findings. This systematic approach prevents coverage gaps.

If working on a web application which includes a frontend and a backend, make sure you have checked reference files for BOTH layers.

If no relevant reference file exists for a technology in the stack, use your general knowledge of security best practices for that language or framework.

**Step 1b output:** Before proceeding to Step 2, write a short table in the report showing which reference files were loaded and which were skipped with reasons. This makes the review scope transparent.

### Step 2: Operate in the appropriate mode

From there it can operate in a few ways.

1. The primary mode is to just use the information to write secure by default code from this point forward. This is useful for starting a new project or when writing new code.

2. The secondary mode is to passively detect vulnerabilities while working in the project and writing code for the user. Critical or very important vulnerabilities or major issues going against security guidance can be flagged and the user can be told about them. This passive mode should focus on the largest impact vulnerabilities and secure defaults.

3. The user can ask for a security report or to improve the security of the codebase. In this case a full report should be produced describe anyways the project fails to follow security best practices guidance. The report should be prioritized and have clear sections of severity and urgency. Then offer to start working on fixes for these issues. See #fixes below.

### Step 3: Rule Checklist Verification (Report Mode Only)

After writing all findings, return to each reference file's **Rule Checklist** (at the end of the file) and confirm every rule was explicitly considered — either as a finding in the report or as not applicable with a clear reason. If you discover a rule you missed, add the finding to the report before finalizing.

## Workflow Decision Tree

- If the language/framework is unclear, inspect the repo to determine it and list your evidence.
- If matching guidance exists in `references/`, load only the relevant files and follow their instructions.
- If no matching guidance exists, consider if you know any well known security best practices for the chosen language and or frameworks, but if asked to generate a report, let the user know that concrete guidance is not available (you can still generate the report or detect for sure critical vulnerabilities)

# Overrides

While these references contain the security best practices for languages and frameworks, customers may have cases where they need to bypass or override these practices. Pay attention to specific rules and instructions in the project's documentation and prompt files which may require you to override certain best practices. When overriding a best practice, you MAY report it to the user, but do not fight with them. If a security best practice needs to be bypassed / ignored for some project specific reason, you can also suggest to add documentation about this to the project so it is clear why the best practice is not being followed and to follow that bypass in the future.

# Report Format

When producing a report, you should write the report as a markdown file in `security_best_practices_report.md` or some other location if provided by the user. You can ask the user where they would like the report to be written to.

The report should have a short executive summary at the top. The executive summary MUST include the **threat model assessment** from Step 0 (deployment type, trust boundary, network exposure). This ensures the reader understands why findings are rated at their severity level.

The report should be clearly delineated into multiple sections based on severity of the vulnerability. The report should focus on the most critical findings as these have the highest impact for the user. All findings should be noted with an numeric ID to make them easier to reference.

For each finding, severity MUST be calibrated against the threat model established in Step 0. If a finding would be higher severity in a different deployment context, note this (e.g., "Low for local CLI; would be High if exposed as API endpoint").

**Severity consistency rule:** The severity label in the section header, the finding body, and the summary table MUST all be identical. Use only the calibrated severity for the actual deployment context. Never assign a higher severity in a heading than the body text justifies.

For critical findings include a one sentence impact statement.

Once the report is written, also report it to the user directly, although you may be less verbose. You can offer to explain any of the findings or the reasons behind the security best practices guidance if the user wants more info on any findings.

Important: When referencing code in the report, make sure to find and include line numbers for the code you are referencing.

After you write the report file, summarize the findings to the user.

Also tell the user where the final report was written to

# Fixes

**STOP after writing the report. Do NOT apply any fixes automatically.**

After writing the report file, summarize the findings to the user and WAIT for explicit instruction before modifying any code. The user must explicitly ask you to fix a specific finding before you make any changes to the codebase.

If you produced a report, let the user read the report and ask to begin performing fixes.

If you passively found a critical finding, notify the user and ask if they would like you to fix this finding.

When producing fixes, focus on fixing a single finding at a time. The fixes should have concise clear comments explaining that the new code is based on the specific security best practice, and perhaps a very short reason why it would be dangerous to not do it in this way.

**IMPORTANT fix quality rules:**
- Every code fix MUST be functionally correct. If you provide a code snippet, it must actually work as described. Do not provide fixes that contradict themselves (e.g., opening a file descriptor for safety but then writing via filename, bypassing the protection).
- Do not add interactive prompts (`input()`) to library functions that are called programmatically — this breaks automation and pipeline usage.
- Do not over-engineer fixes: a 300-line CLI tool does not need a `security_utils.py` module, custom exception hierarchies, or decorator-based validation. Prefer inline, minimal fixes.
- Test your fix logic mentally: trace through the code path and verify the fix actually prevents the issue described.

Always consider if the changes you want to make will impact the functionality of the user's code. Consider if the changes may cause regressions with how the project works currently. It is often the case that insecure code is relied on for other reasons (and this is why insecure code lives on for so long). Avoid breaking the user's project as this may make them not want to apply security fixes in the future. It is better to write a well thought out, well informed by the rest of the project, fix, then a quick slapdash change.

Always follow any normal change or commit flow the user has configured. If making git commits, provide clear commit messages explaining this is to align with security best practices. Try to avoid bunching a number of unrelated findings into a single commit.

Always follow any normal testing flows the user has configured (if any) to confirm that your changes are not introducing regressions. Consider the second order impacts the changes may have and inform the user before making them if there are any.

# General Security Advice

Below is a few bits of secure coding advice that applies to almost any language or framework.

### Avoid Using Incrementing IDs for Public IDs of Resources

When assigning an ID for some resource, which will then be used by exposed to the internet, avoid using small auto-incrementing IDs. Use longer, random UUID4 or random hex string instead. This will prevent users from learning the quantity of a resource and being able to guess resource IDs.

### A note on TLS

While TLS is important for production deployments, most development work will be with TLS disabled or provided by some out-of-scope TLS proxy. Due to this, be very careful about not reporting lack of TLS as a security issue. Also be very careful around use of "secure" cookies. They should only be set if the application will actually be over TLS. If they are set on non-TLS applications (such as when deployed for local dev or testing), it will break the application. You can provide a env or other flag to override setting secure as a way to keep it off until on a TLS production deployment. Additionally avoid recommending HSTS. It is dangerous to use without full understanding of the lasting impacts (can cause major outages and user lockout) and it is not generally recommended for the scope of projects being reviewed by codex.
