# Bash CLI Security Reference Specification

This document is a **precise, rule-based security reference** for **Bash shell scripts** used as **CLI tools** or in **CI/CD automation**. Focus: repeatable, statically checkable rules, with concrete anti-patterns, fix patterns, and exact shell syntax (Bash). Bash is powerful, but unforgiving: many bugs are not "just" bugs — they become **argument injection**, **data loss**, or in the worst case **RCE** as soon as inputs are partially untrusted.

## Scope and Threat Model

**Applies to:** `#!/usr/bin/env bash` / `#!/bin/bash` scripts that (a) process user parameters, (b) invoke external commands (`curl`, `git`, `ssh`, `tar`, etc.), (c) run in CI/CD runners, or (d) run as root/service/daemon.

**Typical untrusted input channels:**
- CLI arguments (`"$@"`), environment variables, files from the repo/checkout, artifacts from previous pipeline scopes, network responses (e.g., `curl` output), tool outputs (e.g., `git status --porcelain`), host/branch/tag names.

**Why Bash is particularly risky:** Unquoted expansions trigger **word splitting** and then **pathname expansion (globbing)**; this changes the argument list and can turn seemingly harmless code paths into dangerous ones.

**Self-hosted context:** In typical self-hosted / Home Assistant setups, these scripts run on a single-user Linux host that also manages Docker containers. Scripts invoking Docker commands (`docker compose`, `docker exec`) are explicit scope — the script operator has local access to the Docker daemon, which is equivalent to root on the host.

## Severity Model

For each rule, severity is assessed separately:

- **Local (Dev script):** Typically single-user, limited impact (mostly "just" local data loss/leak).
- **CI/CD Runner:** Often elevated privileges on tokens/secrets/artifacts; log leaks are a classic; an attacker can influence the pipeline via PR/branch.
- **Root/Daemon:** Maximum impact; PATH/command/argument injection can directly lead to privilege escalation.

Scale: **Low / Medium / High / Critical**.

## Rules for Script Hardening Headers and Error Behavior

### BASH-CLI-HDR-001 — Use an explicit hardening header, but only if you truly understand the semantics.

`set -e` (errexit) terminates the script on non-zero status, but **not** in several important contexts (e.g., in `if` tests, parts of `&&`/`||` lists, or in pipelines except the last command — depending on `pipefail`). This is not a "bug", it is Bash design. `set -u` (nounset) makes unset variables into errors (with defined exceptions like `"$@"`). `set -o pipefail` changes the pipeline exit status to "last failure in the pipeline". `IFS` controls word splitting.

Vulnerable:
```bash
#!/usr/bin/env bash
# No hardening: errors are ignored, unset vars remain unnoticed.
deploy() {
  echo "Deploy to $ENV"        # ENV may be empty/unset
  build | upload             # build can fail, upload still runs
  rm -rf $TARGET_DIR         # word splitting / globbing
}
deploy
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

deploy() {
  echo "Deploy to ${ENV:?ENV must be set}"
  build | upload
  rm -rf -- "$TARGET_DIR"
}
deploy
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: Critical.

---

### BASH-CLI-HDR-002 — `set -e` is no substitute for explicit error handling; document expected non-zero returns.

`-e` does **not** trigger in all contexts; it can cause scripts to "randomly" abort when a command returns non-zero that is actually expected (e.g., `grep -q` on "no match"). Bash defines very specifically when the shell **does not** exit.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

# Expected: no match is ok. Reality: script may abort.
grep -q "enabled=true" config.ini
echo "Config ok"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

if grep -q "enabled=true" config.ini; then
  echo "Feature enabled"
else
  echo "Feature disabled (expected non-match)"
fi
```

Severity: Local: Low · CI/CD: Medium · Root/Daemon: Medium.

---

### BASH-CLI-HDR-003 — Be aware of `inherit_errexit`: command substitution may not "inherit" `-e` by default.

Bash can disable `errexit` inside `$(...)` by default; `shopt -s inherit_errexit` changes this. This is one of the sneakiest edge cases because people believe "strict mode" covers everything.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

# Feeling: "If cmd fails, script aborts."
# Reality: depending on Bash/mode, -e in $(...) may not apply.
token="$(fetch_token)"
echo "Token length: ${#token}"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail
# Optional (if you have reviewed the implications):
# shopt -s inherit_errexit

if token="$(fetch_token)"; then
  echo "Token length: ${#token}"
else
  echo "fetch_token failed" >&2
  exit 1
fi
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: High.

---

### BASH-CLI-HDR-004 — `IFS=$'\n\t'` is damage control, not a free pass.

Word splitting happens based on `IFS` **only** on unquoted expansion. The clean fix is almost always: **quote** or **use arrays**. `IFS=$'\n\t'` reduces "space-splitting" accidents but can break intentionally space-separated lists. Bash describes exactly how word splitting with IFS works.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# Expecting: split on spaces
names="alice bob carol"
for n in $names; do
  echo "Hello $n"
done
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

names="alice bob carol"

# Explicitly split (set IFS locally) or use arrays:
IFS=' ' read -r -a name_arr <<<"$names"
for n in "${name_arr[@]}"; do
  echo "Hello $n"
done
```

Severity: Local: Low · CI/CD: Low · Root/Daemon: Medium.

## Rules Against Command Injection via Unquoted Variables

### BASH-CLI-QUO-001 — Quote every variable used as an argument.

Unquoted expansion triggers word splitting and then globbing. This is the standard cause of "suddenly there are 12 arguments" or "why does `*` expand here?!".

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

user_input="$1"
rm -rf $user_input
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

user_input="$1"
rm -rf -- "$user_input"
```

Severity: Local: High · CI/CD: High · Root/Daemon: Critical.

---

### BASH-CLI-QUO-002 — Use arrays for "lists of arguments" (flags/options), never string concatenation.

Google's Shell Style Guide recommends arrays "for safe quoting of lists of elements, especially command-line flags". ShellCheck warns that quoting prevents word splitting and globbing.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

CURL_FLAGS="-sS --fail --retry 3"
curl $CURL_FLAGS "$URL"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

curl_flags=( -sS --fail --retry 3 )
curl "${curl_flags[@]}" "$URL"
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: High.

---

### BASH-CLI-QUO-003 — Forward arguments exactly with `"$@"`; never use unquoted `$@`/`$*` for "pass everything through".

Unquoted `$@`/`$*` is a classic broken idea: join/split/glob happens. (ShellCheck explains this very directly.)

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

run_tool() {
  tool $@     # broken with spaces/globs
}
run_tool "$@"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

run_tool() {
  tool "$@"
}
run_tool "$@"
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: High.

---

### BASH-CLI-INJ-001 — No `eval` on untrusted or partially untrusted input; `eval` executes strings as shell code.

`eval` concatenates arguments into a command string and executes it. That is by definition "string → code".

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

cmd="$1"
eval "$cmd"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

# Whitelist + direct execution instead of eval
case "$1" in
  status) git status ;;
  fetch)  git fetch --all ;;
  *) echo "Unknown subcommand" >&2; exit 2 ;;
esac
```

Severity: Local: High · CI/CD: Critical · Root/Daemon: Critical.

## Rules for Argument Injection and Option Parsing

### BASH-CLI-ARG-001 — Use `--` (end of options) before passing user-controlled arguments to option-parsing tools.

Many tools interpret "argument starts with `-`" as an option. `--` ends option parsing (if the tool supports it). `curl` documents explicitly: an argument that is exactly `--` marks the end of options; after that, everything is interpreted as a URL argument, even if it starts with `-`.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

url="$1"
curl -sS "$url"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

url="$1"
curl -sS -- "$url"
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: High.

---

### BASH-CLI-ARG-002 — For `git`: separate options and pathspec with `--`.

Git commands document in their usage an explicit `[ -- ] [<pathspec>…]` (e.g., `git status`). This is specifically to prevent option/argument confusion.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

path="$1"
git status "$path"     # can be interpreted as an option if path is "-X" or similar
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

path="$1"
git status -- "$path"
```

Severity: Local: Low · CI/CD: Medium · Root/Daemon: Medium.

---

### BASH-CLI-ARG-003 — For tools without guaranteed `--` support: validate "no leading `-`" and restrict allowed characters.

Not every tool promises `--` in its synopsis. For `ssh(1)`, `--` is not documented in the synopsis; additionally, a "complete command line" is formed from `command` + `argument ...` and concatenated with spaces for remote execution. This makes "here is a string" particularly dangerous.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

host="$1"
remote_cmd="$2"
ssh "$host" $remote_cmd   # split + remote injection surface
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

host="$1"
remote_path="$2"

# Minimal validation: no leading '-', no spaces/control chars
case "$host" in
  -*) echo "Invalid host" >&2; exit 2 ;;
esac

case "$remote_path" in
  *[$' \t\r\n']*) echo "Invalid remote path" >&2; exit 2 ;;
esac

# Remote: avoid string commands; pass data via stdin + fixed commands
ssh "$host" "bash -s" <<'EOF'
set -euo pipefail
# ... server-side script logic, no client-side interpolation ...
EOF
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: Critical.

---

### BASH-CLI-ARG-004 — For `sudo`: end sudo options with `--` and pass only the target command/arguments after it.

`sudo(8)` documents `--` explicitly as "end of sudo options; further options are passed to the command". Additionally, sudo deliberately limits options "that take a value" to single use to cushion poorly written scripts with user-controlled input.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

user_cmd="$1"
sudo $user_cmd   # sudo options + command get mixed up
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

# Whitelist or fixed command structure:
target="/usr/bin/systemctl"
service="$1"

sudo -- "$target" restart -- "$service"
```

Severity: Local: High · CI/CD: Critical · Root/Daemon: Critical.

## Rules for Tempfiles, PATH, and Secrets

### BASH-CLI-TMP-001 — No predictable temp filenames; use `mktemp` (file or directory).

Predictable temp names are TOCTOU/race condition fodder. `mktemp` creates unique names and is designed exactly for this. (findutils/sudoers use similar concepts; security literature has warned against "/tmp/foo.$$" forever.)

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

tmp="/tmp/mytool.$$"
echo "data" > "$tmp"
do_something <"$tmp"
rm -f "$tmp"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

tmp="$(mktemp -t mytool.XXXXXXXXXX)"
cleanup() { rm -f -- "$tmp"; }
trap cleanup EXIT INT TERM

echo "data" > "$tmp"
do_something <"$tmp"
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: Critical.

---

### BASH-CLI-TMP-002 — `trap` cleanup must cover `EXIT`; the `EXIT` trap runs before shell termination.

Bash documents: "Any trap on EXIT is executed before the shell terminates"; and "If sigspec is EXIT (0), action is executed on exit from the shell."

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

tmp="$(mktemp -t mytool.XXXXXXXXXX)"
trap 'rm -f -- "$tmp"' INT TERM   # EXIT is missing
work_with_tmp "$tmp"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

tmp="$(mktemp -t mytool.XXXXXXXXXX)"
trap 'rm -f -- "$tmp"' EXIT INT TERM
work_with_tmp "$tmp"
```

Severity: Local: Low · CI/CD: Medium · Root/Daemon: High.

---

### BASH-CLI-PATH-001 — Set `PATH` early to a safe value, especially for sudo/root context.

sudoers(5) describes `secure_path` explicitly as a protective measure: otherwise, a user can hijack commands through PATH manipulation when a script executes other commands without a fully-qualified path.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

# Relies on inherited PATH
tar -xf "$archive"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

# Minimal safe PATH (example; adjust to your system)
PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

/usr/bin/tar -xf -- "$archive"
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: Critical.

---

### BASH-CLI-PATH-002 — Avoid relative paths for security-critical executables; prefer absolute paths or verify via `command -v`.

When a script searches for tools via PATH, that is an attack surface. sudoers(5) names exactly this problem ("execute other commands without using a fully-qualified path name") as the motivation for `secure_path`.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

./helper --do-stuff   # relative path; can hit something different in a different CWD
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
"$script_dir/helper" --do-stuff
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: High.

---

### BASH-CLI-SEC-001 — Never pass secrets as CLI arguments; `ps`/`/proc/<pid>/cmdline` can expose them.

The kernel procfs documentation explains that `/proc/<pid>/cmdline` is considered "sensitive" and `hidepid` exists partly for this reason; when `hidepid=0` (classic/default), other users can see process info. This is exactly the leak channel for "API_KEY in argv".

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

curl -H "Authorization: Bearer $TOKEN" "https://api.example.com"
# or worse:
some_tool --token="$TOKEN"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

# Secret via stdin or file (example: build header from stdin)
auth_header="Authorization: Bearer ${TOKEN:?}"
curl -H "$auth_header" -- "https://api.example.com"

# Better, if the tool supports it: secret from file/FD instead of argv
```

Severity: Local: Medium · CI/CD: Critical · Root/Daemon: High.

---

### BASH-CLI-SEC-002 — `set -x` (xtrace) leaks secrets (expanded commands + args) in logs; disable around secret scopes.

Bash documents: `-x` prints a trace of commands **after** expansion, **including** arguments, before execution. That is essentially "log everything, including secrets".

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail
set -x

curl -H "Authorization: Bearer $TOKEN" -- "https://api.example.com"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail
set -x

set +x
curl -H "Authorization: Bearer ${TOKEN:?}" -- "https://api.example.com"
set -x
```

Severity: Local: Medium · CI/CD: Critical · Root/Daemon: High.

---

### BASH-CLI-SEC-003 — In CI/CD: prevent "secret echoing" via environment dumps; sudoers uses `env_reset`/minimal environment by default.

sudoers(5) describes "command environment": env vars can influence program behavior; by default `env_reset` is active and creates a minimal environment. This is both a hint and baseline: env is a security surface.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

env | sort
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

# Only explicitly whitelisted debug output, never full env dumps
echo "CI job: ${CI_JOB_ID:-unknown}"
```

Severity: Local: Low · CI/CD: High · Root/Daemon: Medium.

## Rules for Privileges, Input Validation, External Output, and Here-Docs

### BASH-CLI-PRIV-001 — Never make shell scripts SUID/SGID.

Linux ignores setuid/setgid bits on scripts ("Linux ignores the set-user-ID and set-group-ID bits on scripts"). Even if some "workarounds" exist: this is not a secure foundation for privilege design.

Vulnerable:
```bash
# chmod u+s myscript.sh   # "should run as root"
```

Fixed:
```bash
# Design: privileged helper as a proper binary OR a sudoers rule on the exact command.
# Example (conceptual):
# sudoers: user ALL=(root) NOPASSWD: /usr/local/bin/mytool-helper
```

Severity: Local: High · CI/CD: Critical · Root/Daemon: Critical.

---

### BASH-CLI-PRIV-002 — When privileges are needed: use `sudo -- <cmd> ...` and set PATH/arguments explicitly.

sudoers(5) names PATH manipulation as a risk; `sudo(8)` documents `--` for separating options from the command.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

sudo systemctl restart "$service"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail
PATH="/usr/sbin:/usr/bin:/sbin:/bin"; export PATH

sudo -- /usr/bin/systemctl restart -- "$service"
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: High.

---

### BASH-CLI-FS-001 — Validate file paths strictly: no spaces/control chars in "identifiers", use `--`, and never leave variables unquoted.

Word splitting + globbing happen on unquoted expansion. Also, unusual filenames (including newlines) are real; safe processing uses NUL-delimited workflows (`find -print0`).

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

file="$1"
cp $file /backup/
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

file="$1"

# Minimal checks (make stricter depending on the tool):
case "$file" in
  ""|*[$'\0']*) echo "Invalid path" >&2; exit 2 ;;  # NUL can't appear in argv, but good as a defensive pattern
esac

cp -- "$file" /backup/
```

Severity: Local: Medium · CI/CD: Medium · Root/Daemon: High.

---

### BASH-CLI-FS-002 — Never process file lists with `for x in $(...)`; use NUL delimiters and `read -d ''`.

GNU `find` documents `-print0` (NUL instead of newline), specifically to handle filenames with newlines/whitespace correctly; `xargs -0` is the counterpart. Bash `read -d` can terminate on NUL with an empty delimiter.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

for f in $(find . -type f); do
  process "$f"
done
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

find . -type f -print0 |
  while IFS= read -r -d '' f; do
    process "$f"
  done
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: High.

---

### BASH-CLI-EXEC-001 — Capture external command output with clean exit status handling (no status masking through assignments/`set -e` surprises).

`set -e` has defined exceptions (e.g., in `if` tests); you can use this deliberately to handle error paths cleanly instead of "random exit".

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

out="$(some_cmd)"      # error handling is unclear
echo "$out"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

if out="$(some_cmd)"; then
  echo "$out"
else
  rc=$?
  echo "some_cmd failed with $rc" >&2
  exit "$rc"
fi
```

Severity: Local: Low · CI/CD: Medium · Root/Daemon: Medium.

---

### BASH-CLI-EXEC-002 — No `eval`/`source` on output from external commands (e.g., `eval "$(curl ...)"`).

`eval` executes strings as shell code. Combined with network/tool output, this is textbook RCE.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

eval "$(curl -sS https://example.com/install.sh)"
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

# Download as a file, verify (checksum/signature), then execute explicitly:
curl -sS --output installer.sh -- "https://example.com/install.sh"
# verify installer.sh ...
bash installer.sh
```

Severity: Local: Critical · CI/CD: Critical · Root/Daemon: Critical.

---

### BASH-CLI-EXEC-003 — Use machine-readable outputs (e.g., NUL-terminated) instead of "human output" for parsing.

Git documents `-z/--null` in `git config` for safe parsing without confusion from linebreaks in values.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

# human output, not stable
git config --list | while read -r line; do
  echo "$line"
done
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

git config -z --list |
  while IFS= read -r -d '' kv; do
    printf '%s\n' "$kv"
  done
```

Severity: Local: Low · CI/CD: Medium · Root/Daemon: Medium.

---

### BASH-CLI-HDOC-001 — Quote the heredoc delimiter (`<<'EOF'`) when the body contains untrusted data or when sending remote scripts via ssh.

When the end token is **unquoted**, parameter expansion and command substitution happen in the heredoc body. ShellCheck explicitly warns about this.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

payload="$1"
cat <<EOF > config.txt
user_input=$payload
EOF
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

payload="$1"
cat <<'EOF' > config.txt
# literal heredoc, no expansion
user_input=$payload
EOF
```

Severity: Local: Medium · CI/CD: High · Root/Daemon: High.

---

### BASH-CLI-HDOC-002 — Here-strings: expansion happens, but Bash does not do word splitting/globbing; still always quote and never use as code.

Bash documents for here-strings (`<<< word`): tilde/parameter/command/arithmetic expansion + quote removal happen, but **filename expansion and word splitting do not**; the result goes as a single string (with newline) to stdin.

Vulnerable:
```bash
#!/usr/bin/env bash
set -euo pipefail

data="$1"
some_parser <<< $data    # unquoted; also: why risk it?
```

Fixed:
```bash
#!/usr/bin/env bash
set -euo pipefail

data="$1"
some_parser <<<"$data"
```

Severity: Local: Low · CI/CD: Medium · Root/Daemon: Medium.

## What NOT to Report for Bash CLI Scripts

- **PATH manipulation findings** if the script runs on a single-user workstation where the user already controls PATH and all executables.
- **`set -e` "over-abort" on expected non-zero returns** when the script explicitly handles the non-zero case (e.g., `if grep -q ...`).
- **Relative executable paths** in helper scripts within a controlled project directory, when the script is not used with sudo or in multi-user contexts.
- **`set -x` in local debugging** when the script is run interactively by the owner and logs are not shipped anywhere.
- **Secrets in environment variables** for local-only scripts where the environment is not shared with untrusted processes.

## Scanning Heuristics

High-signal patterns to search for:
- `eval`, `source` with external content: `eval "\$(...)"`, `source <(curl ...)`, `eval "\$(wget ...)"`.
- Unquoted variable expansion: search for `$var` or `$var/...` not inside `"..."`.
- `shell=True` subprocess equivalents: `bash -c "..."`, `sh -c "..."`, `ssh ... "$cmd"`.
- String-built commands: `curl "$url"`, `git ... $(cmd)`, `ssh ... $var`.
- `$(...)` with untrusted content: trace back to origin of the substituted value.
- `mktemp` not used: look for `/tmp/`, `$$` in paths, `ioutil.TempFile` equivalents (if mixed language).

Low-signal patterns (report only if context confirms untrusted input):
- `set -e` behavior in `if` tests (expected non-zero is legitimate).
- Missing `--` in local-only scripts with static arguments.
- Heredoc without quoting when the body is known-static.

## Summary Table

| Rule ID | Short Description | Max Severity (Root/Daemon) |
|---|---|---|
| BASH-CLI-HDR-001 | Hardening header with understood semantics | Critical |
| BASH-CLI-HDR-002 | `set -e` not a substitute for error logic | Medium |
| BASH-CLI-HDR-003 | `inherit_errexit`/command substitution edge cases | High |
| BASH-CLI-HDR-004 | `IFS=$'\n\t'` as damage control only; explicit split | Medium |
| BASH-CLI-QUO-001 | Quote all variables as arguments + `--` for paths | Critical |
| BASH-CLI-QUO-002 | Argument lists as arrays, not string concatenation | High |
| BASH-CLI-QUO-003 | Forward arguments correctly with `"$@"` | High |
| BASH-CLI-INJ-001 | No `eval` on (partially) untrusted input | Critical |
| BASH-CLI-ARG-001 | `curl`: `--` before user-controlled URL/args | High |
| BASH-CLI-ARG-002 | `git`: `--` before pathspec | Medium |
| BASH-CLI-ARG-003 | `ssh`: no untrusted remote command strings; validate | Critical |
| BASH-CLI-ARG-004 | `sudo`: `--` + no user-controlled sudo options | Critical |
| BASH-CLI-TMP-001 | Tempfiles only via `mktemp`, no predictable names | Critical |
| BASH-CLI-TMP-002 | Cleanup via `trap ... EXIT INT TERM` | High |
| BASH-CLI-PATH-001 | Set PATH early to safe value (esp. root/sudo) | Critical |
| BASH-CLI-PATH-002 | No relative executable paths; fix script_dir | High |
| BASH-CLI-SEC-001 | Secrets never in argv; `ps`/`/proc/<pid>/cmdline` risk | High |
| BASH-CLI-SEC-002 | `set -x` leaks secrets; `set +x` around secret scopes | High |
| BASH-CLI-SEC-003 | No env dumps in CI; env is a security surface | Medium |
| BASH-CLI-PRIV-001 | No SUID/SGID shell scripts | Critical |
| BASH-CLI-PRIV-002 | Privileges cleanly with `sudo -- /abs/path ...` | High |
| BASH-CLI-FS-001 | Validate input paths; never unquoted; NUL/whitespace traps | High |
| BASH-CLI-FS-002 | File lists NUL-delimited (`-print0`, `read -d ''`) | High |
| BASH-CLI-EXEC-001 | Output capture with clean exit status handling | Medium |
| BASH-CLI-EXEC-002 | No `eval`/`source` on external output | Critical |
| BASH-CLI-EXEC-003 | Machine-readable output formats (e.g., NUL) instead of human parsing | Medium |
| BASH-CLI-HDOC-001 | Heredocs: quote delimiter to prevent expansion | High |
| BASH-CLI-HDOC-002 | Here-strings quote; never use as code | Medium |

## Sources

- Bash Reference Manual (parameter expansion, word splitting, globbing, here-docs): https://www.gnu.org/software/bash/manual/
- ShellCheck — static analysis for shell scripts: https://www.shellcheck.net/
- Google's Shell Style Guide: https://google.github.io/styleguide/shellguide.html
- sudoers(5) man page (secure_path, env_reset, command environment): https://www.sudo.ws/man/sudoers.man.html
- sudo(8) man page (-- option separator): https://www.sudo.ws/man/sudo.man.html
- proc(5) man page (/proc/<pid>/cmdline sensitivity): https://man7.org/linux/man-pages/man5/proc.5.html
- OWASP Command Injection: https://cheatsheetseries.owasp.org/cheatsheets/Command_Injection_Prevention_Cheat_Sheet.html

## Rule Checklist — Did you check all of these?

Before finalizing the report, verify each rule was considered:

| Rule-ID | Topic | Checked? |
|---|---|---|
| BASH-CLI-HDR-001 | Hardening header (set -euo pipefail) | ☐ |
| BASH-CLI-HDR-002 | set -e not a substitute for error logic | ☐ |
| BASH-CLI-HDR-003 | inherit_errexit and command substitution | ☐ |
| BASH-CLI-HDR-004 | IFS as damage control | ☐ |
| BASH-CLI-QUO-001 | Quote every variable | ☐ |
| BASH-CLI-QUO-002 | Arrays for argument lists | ☐ |
| BASH-CLI-QUO-003 | Forward arguments with "$@" | ☐ |
| BASH-CLI-INJ-001 | No eval on untrusted input | ☐ |
| BASH-CLI-ARG-001 | Use -- before user-controlled arguments | ☐ |
| BASH-CLI-ARG-002 | git: use -- before pathspec | ☐ |
| BASH-CLI-ARG-003 | ssh/tools without -- support | ☐ |
| BASH-CLI-ARG-004 | sudo: use -- and no user-controlled options | ☐ |
| BASH-CLI-TMP-001 | No predictable temp filenames; use mktemp | ☐ |
| BASH-CLI-TMP-002 | trap cleanup must cover EXIT | ☐ |
| BASH-CLI-PATH-001 | Set PATH early to safe value | ☐ |
| BASH-CLI-PATH-002 | Avoid relative paths for executables | ☐ |
| BASH-CLI-SEC-001 | Never pass secrets as CLI arguments | ☐ |
| BASH-CLI-SEC-002 | set -x leaks secrets | ☐ |
| BASH-CLI-SEC-003 | Prevent secret echoing in CI/CD | ☐ |
| BASH-CLI-PRIV-001 | Never make scripts SUID/SGID | ☐ |
| BASH-CLI-PRIV-002 | Use sudo cleanly | ☐ |
| BASH-CLI-FS-001 | Validate file paths strictly | ☐ |
| BASH-CLI-FS-002 | NUL delimiters for file lists | ☐ |
| BASH-CLI-EXEC-001 | Clean error handling for external commands | ☐ |
| BASH-CLI-EXEC-002 | No eval/source on external output | ☐ |
| BASH-CLI-EXEC-003 | Machine-readable output formats | ☐ |
| BASH-CLI-HDOC-001 | Quote heredoc delimiter | ☐ |
| BASH-CLI-HDOC-002 | Here-strings: always quote | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
