# Python CLI / Script / Data Processing Security Reference (Python 3.x)

This document is a **security reference** for Python code that is NOT a web application:
- CLI tools (argparse, click, etc.)
- Data processing scripts
- File transformation pipelines
- Automation scripts
- Libraries consumed by other Python code

It is written as a set of **normative requirements** ("MUST/SHOULD/MAY") plus **audit rules** (what bad patterns look like, how to detect them, and how to fix/mitigate them).

## Scope and Threat Model: CLI Tools Are NOT Web Services

**CRITICAL: Read this section before writing any findings.**

A CLI tool runs with the privileges of the invoking user. The user already has:
- Full filesystem access (at their permission level)
- Shell command execution ability
- Environment variable access
- Network access

Therefore, many web-application vulnerabilities do NOT apply or have drastically reduced severity:

| Web finding | CLI severity | Reason |
|---|---|---|
| Path traversal on input | **Low** | User can already `cat` any file they can access |
| Path traversal on output | **Low-Medium** | User can already write anywhere; Medium if used in pipelines with less-trusted input |
| SSRF | **N/A** | Only relevant if tool fetches user-controlled URLs |
| CSRF | **N/A** | No browser/cookie context |
| Rate limiting | **N/A** | No network endpoint |
| Session management | **N/A** | No sessions |
| CORS | **N/A** | No HTTP |
| Authentication | **N/A** | OS-level auth (user login) is the boundary |
| Information disclosure in stderr | **Low** | User already has access to the system; stderr is local |

**When severity IS elevated for CLI tools:**
- When the tool is used in **automated pipelines** where input files come from external/less-trusted sources
- When the tool runs as a **privileged service** (root, daemon, container entrypoint)
- When the tool processes **network-fetched content** (downloaded files, API responses)
- When the tool is **distributed as a package** and runs in diverse environments

Always state the deployment context that would elevate severity.

**Self-hosted context:** In typical self-hosted / Home Assistant setups, these Python scripts run as local CLI tools on the host system. If the project also has a web API or Docker deployment layer, those have a different threat model — ask the user if scope is unclear. Modbus Python scripts have their own reference file (`python-modbus-tcp-security.md`).

## Severity Calibration Table

| Issue | Interactive CLI (single-user) | Pipeline / Automation | Privileged Daemon / Container Entrypoint |
|---|---|---|---|
| Unsafe deserialization | Medium | High | Critical |
| Code injection (eval/exec) | Medium | High | Critical |
| XML parser hardening | Medium (defense-in-depth) | High | High |
| Path traversal (input) | Low | Medium | Medium |
| Path traversal (output) | Low | Medium | Medium |
| Hardcoded secrets | Medium | High | High |
| Error swallowing (security-relevant) | Low | Medium | Medium |

## Operating Modes

### 1.1 Generation Mode (default)
When asked to write new CLI/script code:
- MUST follow every **MUST** requirement in this spec.
- SHOULD follow every **SHOULD** requirement unless the user explicitly says otherwise.

### 1.2 Passive Review Mode
While working in a Python CLI/script project:
- MUST "notice" violations of this spec in touched/nearby code.
- SHOULD mention issues with a brief explanation + minimal fix.

### 1.3 Active Audit Mode (explicit scan request)
When the user asks to "scan", "audit", or produce a security report:
- MUST systematically search the codebase for violations of this spec.
- MUST output findings in a structured format (see SKILL.md §Report Format).
- MUST calibrate severity to the actual deployment context (see §above).

## Rules (Generation + Audit)

### PY-CLI-XML-001: XML Parsers MUST Be Configured with Secure Defaults
Severity: **Medium** (defense-in-depth for local CLI; High if processing untrusted/external XML files)

Understanding the actual library defaults is critical.

#### lxml (etree) actual defaults (as of lxml 3.x/4.x/5.x):
- `resolve_entities=True` — resolves **internal** predefined entities (`&amp;`, `&lt;`, etc.) and **inline DTD-declared entities**. Does NOT by itself enable classic XXE file exfiltration because `load_dtd=False`.
- `load_dtd=False` — does NOT load external DTD files. External entities defined in external DTDs are NOT processed by default.
- `no_network=True` (lxml >= 4.0) — blocks network access during parsing.
- lxml has **built-in protection** against billion-laughs-style entity expansion bombs.

**What this means for severity rating:**
- **Classic XXE (file read via external entity in DTD):** NOT possible with lxml defaults because `load_dtd=False`. Severity: N/A at defaults.
- **Inline entity expansion DoS:** Possible but mitigated by lxml's built-in limits. Severity: Low.
- **Defense-in-depth hardening:** Still RECOMMENDED to explicitly set secure flags because: (a) it documents intent, (b) it protects against future library changes, (c) it protects if code is copied to a context using a different parser.

**Do NOT rate this as Critical for a local CLI tool using lxml with default settings.** The correct rating is Medium (defense-in-depth).

Required:
- SHOULD explicitly configure XML parsers with hardened settings.
- MUST harden if the tool processes files from external/untrusted sources.

Insecure patterns:
- `ET.XMLParser()` without explicit security flags
- `xml.etree.ElementTree` (stdlib) without DTD/entity blocking — has weaker defaults
- `xml.sax`, `xml.dom.minidom` — vulnerable to XXE by default

Detection hints:
- `rg -n "ET\.XMLParser\("`
- `rg -n "xml\.etree\.ElementTree\.fromstring"`
- `rg -n "xml\.sax|xml\.dom"`

Fix (lxml):
```python
parser = ET.XMLParser(
    remove_blank_text=False,  # preserve formatting if needed
    resolve_entities=False,    # disable all entity resolution
    no_network=True,         # block network access (already default in lxml 4+)
    load_dtd=False,           # don't load external DTDs (already default)
    huge_tree=False,          # reject very deep/wide trees
)
```

Fix (stdlib xml.etree.ElementTree — if lxml is not available):
```python
# stdlib ElementTree does not support disabling entities directly.
# Use defusedxml as a drop-in replacement:
import defusedxml.ElementTree as ET
tree = ET.parse(input_file)
```

**IMPORTANT for report writers:** When documenting this finding, you MUST state the actual library defaults and explain what is/isn't possible at those defaults.

---

### PY-CLI-PATH-002: File Path Inputs SHOULD Be Validated When Used in Pipelines
Severity: **Low** (local interactive CLI), **Medium** (automated pipeline / CI usage)

Required:
- For interactive CLI tools: path validation is optional (Low priority) — the user already has filesystem access.
- For tools used in pipelines/automation with external input: SHOULD validate paths stay within expected directories.
- MUST NOT use path validation as a substitute for OS-level permissions.

Insecure patterns (relevant only in pipeline/automation context):
- Accepting absolute paths from external configuration without validation
- Constructing output paths from untrusted input without canonicalization
- Following symlinks when writing to shared/temp directories

Fix (when needed):
```python
from pathlib import Path

def validate_within(path: Path, base: Path) -> Path:
    resolved = path.resolve()
    base_resolved = base.resolve()
    resolved.relative_to(base_resolved)  # raises ValueError if outside
    return resolved
```

**Do NOT over-engineer this.** A 3-line inline check is sufficient. Do not create separate security utility modules, custom exception classes, or decorator-based validation for a simple CLI tool.

---

### PY-CLI-EXEC-003: Avoid Shell Execution with Untrusted Input
Severity: **Critical** (if input is from untrusted source), **N/A** (if tool only runs user's own commands)

Required:
- MUST NOT use `os.system()`, `subprocess.run(..., shell=True)`, or `eval()`/`exec()` with any data derived from external/untrusted input.
- SHOULD use `subprocess.run([cmd, arg1, arg2], shell=False)` with argument lists.
- For CLI tools where the user provides the command: this is expected behavior, not a vulnerability (the user already has a shell).

Insecure patterns:
- `os.system(f"command {user_input}")`
- `subprocess.run(f"cmd {arg}", shell=True)`
- `eval(config_value)` or `exec(file_content)`

Detection hints:
- `rg -n "os\.system"`
- `rg -n "subprocess.*shell\s*=\s*True"`
- `rg -n "eval\(|exec\("`
- Trace data origin: if from user's own CLI args → not a finding; if from external file/API → finding.

---

### PY-CLI-DESER-004: Avoid Unsafe Deserialization
Severity: **High** (if deserializing external data), **Low** (if deserializing own data)

Required:
- MUST NOT use `pickle.load()`, `yaml.load()` (without SafeLoader), or `marshal.load()` on untrusted data.
- SHOULD use `json.loads()` for data interchange (safe by design).
- SHOULD use `yaml.safe_load()` instead of `yaml.load()`.

Insecure patterns:
- `pickle.loads(external_data)`
- `yaml.load(f, Loader=yaml.FullLoader)` on untrusted YAML
- `__import__` or `importlib` with user-controlled module names

Detection hints:
- `rg -n "pickle\.load"`
- `rg -n "yaml\.load"`
- `rg -n "marshal\.load"`
- `rg -n "shelve\.open"`

---

### PY-CLI-SYS-005: Avoid sys.path Manipulation for Imports
Severity: **Low** (local development), **Medium** (distributed package)

Required:
- SHOULD use proper Python packaging (relative imports, `pyproject.toml`, installable packages) instead of `sys.path.insert()`.
- If `sys.path` manipulation is unavoidable (e.g., monorepo without packaging): this is a code quality issue, not a security vulnerability, for local-only tools.

Insecure patterns:
- `sys.path.insert(0, user_controlled_path)` — only a real risk if the path is externally controlled
- `sys.path.insert(0, writable_shared_directory)` — module hijack risk in multi-user environments

Fix:
- Convert to proper package structure with `__init__.py` and relative imports.
- Or accept the pattern with a code comment explaining the reason.

**Do NOT rate this as High or Critical.** For a local monorepo tool, this is Low at most.

---

### PY-CLI-EXC-006: Use Specific Exception Handling
Severity: **Low**

Required:
- SHOULD catch specific exceptions instead of bare `except Exception`.
- SHOULD log/report caught exceptions with enough context for debugging.
- MUST NOT silently swallow exceptions in security-critical paths (auth, crypto, file integrity checks).

Insecure patterns:
- `except Exception: continue` (silently ignores all errors including corruption/tampering)
- `except: pass` (catches even SystemExit and KeyboardInterrupt)

Fix:
```python
except (json.JSONDecodeError, OSError) as e:
    print(f"Warning: {filepath}: {e}", file=sys.stderr)
    continue
```

**Context matters:** In a mapping-file loader that skips invalid files, broad exception handling is acceptable if there is no security consequence to skipping a file. Rate this as Low and suggest improvement, do not inflate to Medium/High.

---

### PY-CLI-OUT-007: Enforce Safe Output File Naming
Severity: **Low** (good practice)

Required:
- SHOULD use deterministic, predictable output filenames (e.g., `DRAFT_` prefix).
- SHOULD write to a dedicated output directory rather than in-place modification of input files.
- MUST NOT overwrite input/master files without explicit user confirmation.

Positive patterns to note in reviews:
- `DRAFT_` prefix enforcement
- Dedicated `output/` directory
- Preview/dry-run mode before writing

---

### PY-CLI-SEC-008: Do Not Embed Secrets in Code or Config Files
Severity: **High** (if secrets are committed to version control), **Medium** (if in local-only untracked files)

Required:
- MUST NOT hardcode API keys, tokens, passwords, or encryption keys in source code.
- MUST use environment variables or secret managers for sensitive configuration.
- SHOULD ensure `.gitignore` covers `.env`, credential files, and temporary dumps.

Detection hints:
- Search for patterns: `password =`, `token =`, `api_key =`, `secret =` with string literal values.
- Check for `temp_creds`, `credentials.json`, `.env` in version control.

**Scope note:** If the review scope is a specific CLI tool and there are credential files belonging to a different subsystem (e.g., Docker automation), note them but do not rate them as findings against the CLI tool. Stay within scope.

### PY-CLI-DIAG-009: Diagnostic Output MUST Go to stderr, Not stdout
Severity: **Low** (CLI hygiene), **Medium** (if tool is used in pipelines where stdout is captured/piped)

Required:
- MUST use `print(..., file=sys.stderr)` or `sys.stderr.write()` for all diagnostic, progress, and debug output.
- stdout MUST be reserved for the tool's primary data output (if any) or left clean.
- This prevents diagnostic messages from corrupting piped output or downstream processing.

Insecure patterns:
- `print(f"[DELETE] ...")` — goes to stdout, will interleave with data output
- `print(f"[CLEANUP] ...")` — same issue
- `print(f"Processing {filename}...")` — progress info polluting stdout

Detection hints:
- `rg -n "print\("` — check each print() call for whether it uses `file=sys.stderr`
- Any `print()` without `file=sys.stderr` that outputs diagnostic/progress/debug information is a finding

Fix:
```python
# Before (diagnostic on stdout):
print(f"[DELETE] Element UUID: {uuid}")

# After (diagnostic on stderr):
print(f"[DELETE] Element UUID: {uuid}", file=sys.stderr)
```

---

## What NOT to Report for CLI Tools

These are common false positives that waste report space and erode trust:

- **Rate limiting** on a CLI tool with no network endpoint
- **CSRF/CORS** on a tool with no HTTP interface
- **Session management** on a stateless CLI
- **KeyboardInterrupt cleanup** when there are no temporary resources to clean up
- **File overwrite race conditions (TOCTOU)** on a single-user CLI tool (only relevant for daemons or multi-tenant systems)
- **Information disclosure in error messages** printed to the local user's own terminal
- **Input validation on CLI arguments** when the user has shell access (they can already do anything the "malicious input" would do)

If you would report any of these, you MUST explain the specific deployment scenario where it becomes relevant. "An attacker could..." requires specifying WHO the attacker is and HOW they interact with a local CLI tool.

## Practical Scanning Heuristics

High-signal patterns to search for:

- **Dangerous execution:**
  - `os.system`, `subprocess` + `shell=True`, `eval(`, `exec(`
- **Unsafe deserialization:**
  - `pickle.load`, `yaml.load` (without SafeLoader), `marshal.load`
- **XML parsing without hardening:**
  - `ET.XMLParser()` without `resolve_entities=False`
  - `xml.etree.ElementTree.parse` (stdlib, weaker defaults)
  - `xml.sax`, `minidom`
- **Secrets in code:**
  - String literals assigned to variables named `password`, `token`, `secret`, `key`, `api_key`
  - Hardcoded URLs with credentials (`postgres://user:pass@...`)
- **Broad exception suppression:**
  - `except Exception: pass/continue` in security-relevant paths

## Sources

- lxml FAQ: Is lxml vulnerable to XML bombs? — https://lxml.de/FAQ.html#is-lxml-vulnerable-to-xml-bombs
- lxml API: XMLParser — https://lxml.de/api/lxml.etree.XMLParser-class.html
- defusedxml documentation — https://github.com/tiran/defusedxml
- OWASP: XML External Entity (XXE) Prevention — https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- Python subprocess security — https://docs.python.org/3/library/subprocess.html#security-considerations
- Python pickle security warning — https://docs.python.org/3/library/pickle.html#module-pickle

## Rule Checklist — Did you check all of these?

Before finalizing the report, verify each rule was considered:

| Rule-ID | Topic | Checked? |
|---|---|---|
| PY-CLI-XML-001 | XML parser secure defaults | ☐ |
| PY-CLI-PATH-002 | File path validation in pipelines | ☐ |
| PY-CLI-EXEC-003 | Shell execution with untrusted input | ☐ |
| PY-CLI-DESER-004 | Unsafe deserialization (pickle/yaml) | ☐ |
| PY-CLI-SYS-005 | sys.path manipulation for imports | ☐ |
| PY-CLI-EXC-006 | Specific exception handling | ☐ |
| PY-CLI-OUT-007 | Safe output file naming | ☐ |
| PY-CLI-SEC-008 | Secrets in code or config | ☐ |
| PY-CLI-DIAG-009 | Diagnostic output to stderr, not stdout | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
