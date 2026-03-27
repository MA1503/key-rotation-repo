# Python HTTP Client Security Reference (Python 3.x)

This document is a **security reference** for Python CLI tools and scripts that make **outbound HTTP** requests (e.g., API clients, downloaders, automation scripts) via `requests`, `httpx`, `aiohttp`, or `urllib`.
**Out of scope:** Web server security, server-side auth flows, API gateway concerns.

## Scope and Threat Model: HTTP Clients in CLI Tools Are NOT Automatically "SSRF-vulnerable"

**CRITICAL: Read this section before writing any findings.**

| Finding | CLI severity | Reason |
|---|---|---:|
| SSRF | **N/A → High** | Only relevant if the tool **fetches user-controlled URLs** AND runs in an environment that has more network/secrets access than the attacker. |
| TLS verification disabled | **Medium → High** | Disabling TLS checks means MitM/proxy can manipulate traffic. The default is "verify on" in libraries, but code can disable it. |
| Redirects + Credential leaks | **Low → High** | If the tool carries auth headers/tokens and allows redirects to arbitrary hosts, credential exposure is possible. |
| No timeout | **Medium** | In pipelines: hangs jobs "forever" (requests/urllib defaults can effectively run without timeout). |
| Unbounded response read / JSON parse | **Medium → High** | OOM/DoS through large responses is real, especially in automation. |
| CA pinning | Usually **N/A** | Pinning is more risk than reward in most cases; only for high-risk hostile environments. |
| requests-cache in world-writable/shared dir | **Low → Medium** | Cache can be tampered with or leak credentials; default can be in CWD. |
| Retry logic with side effects | **Medium** | urllib3 retries by default; on non-idempotent requests this can trigger duplicate actions. |
| Async exception handling (anyio/task groups) | **Medium** | ExceptionGroup/missing handling can bury root cause or skip checks. |

**When severity is elevated:**
- Tool runs in **CI/CD** or as a "helper" in build/deploy with access to cloud tokens, SCM tokens, signing keys, etc.
- Tool runs on **cloud VMs/containers** with access to metadata services (e.g., AWS IMDS `169.254.169.254`, GCP metadata).
- Tool accepts **URLs from user input** (CLI arg, config file from PR, stdin, remote job config).

**Self-hosted context:** In typical self-hosted / Home Assistant setups, HTTP clients are automation scripts calling local APIs or services on `127.0.0.1`. There is **no cloud metadata endpoint risk** (no AWS/GCP IMDS) — only the local server is reachable. Relevant: local Docker services called over HTTP with auth tokens in headers.

## Operating Modes

### 1.1 Generation Mode (default)
Generate outbound HTTP code so that:
- TLS verify **stays on**
- Timeouts are set
- Redirects are handled deliberately
- Large responses are streamed/limited

### 1.2 Passive Review Mode
Report SSRF/redirect leaks only when the URL/redirect target is **untrusted** or not clearly constrained.

### 1.3 Active Audit Mode (explicit scan request)
Use detection hints systematically + classify inputs:
- URL source: hardcoded vs config vs CLI arg vs env vs remote.

## Rules (Generation + Audit)

### PY-HTTP-SSRF-001: SSRF — Report Only When URL Is Untrusted
Severity: **High** (untrusted URL + privileged env), otherwise **N/A/Low**

Required:
- MUST report SSRF as a finding **only** when:
  - the tool **fetches user-controllable URLs** (directly or via config) **AND**
  - the tool runs in a context that has access to internal networks/metadata/secrets (CI runner, cloud VM, K8s pod).
- MUST for untrusted URLs at minimum:
  - Scheme allowlist (`https`),
  - Host allowlist or IP-range blocklist (including link-local `169.254.0.0/16`, loopback, RFC1918),
  - Validate redirects separately (see Redirect rules).

Insecure patterns:
- `url = sys.argv[1]; requests.get(url)`
- `url = cfg["url"]; httpx.get(url)` without validation
- "Fetcher" tools that accept arbitrary URLs and run in CI

Fix:
```python
from urllib.parse import urlparse
import ipaddress
import socket

DENY_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local (cloud metadata often here)
]

def is_safe_url(raw: str) -> bool:
    u = urlparse(raw)
    if u.scheme != "https":
        return False
    if not u.hostname:
        return False
    try:
        addr = ipaddress.ip_address(socket.gethostbyname(u.hostname))
    except Exception:
        return False
    return not any(addr in net for net in DENY_NETS)

if not is_safe_url(user_url):
    raise SystemExit("Blocked URL by policy")
```

Detection hints:
- `rg -n "requests\.(get|post|put|patch|delete)\(\s*[^\"']"`
- `rg -n "httpx\.(get|post|request)\(\s*[^\"']"`
- `rg -n "aiohttp\..*\(\s*[^\"']|ClientSession\(.*\)"`
- `rg -n "urllib\.request\.urlopen\(\s*[^\"']"`

Rationale: SSRF is defined as "attacker supplies/modifies URL that server-side code fetches"; in CLI it is only relevant when the attacker controls the URL input AND the tool has access to sensitive internal resources (e.g., cloud metadata).

---

### PY-HTTP-TLS-002: TLS Verification MUST NOT Be Disabled
Severity: **High** (always, except explicitly test/dev with a clear flag)

Required:
- MUST report `verify=False` (requests/httpx) as a security finding.
- MUST report `ssl=False` (aiohttp) or unverified SSLContext (`CERT_NONE`, `check_hostname=False`).
- SHOULD for corporate MITM/custom CAs handle `REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE` deliberately (see ENV rule).

Insecure patterns:
- `requests.get(url, verify=False)`
- `httpx.get(url, verify=False)` (httpx default is `verify=True`)
- `await session.get(url, ssl=False)`
- `ssl._create_unverified_context()` / `ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE`

Fix:
```python
# requests: keep verify default (True) or pass a CA bundle path if needed.
resp = requests.get(url, timeout=10)  # verify=True by default
```

Detection hints:
- `rg -n "verify\s*=\s*False|verify=False"`
- `rg -n "ssl\s*=\s*False|ssl=False"`
- `rg -n "_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False"`

Rationale: Requests documents `verify` default `True` and describes that `verify=False` creates MitM risk. HTTPX API shows `verify=True` as default. aiohttp documents "strict checks for HTTPS by default" and `ssl=False` as a relaxation. Python stdlib HTTP clients have verified certificates/hostnames by default since PEP 476 (Python >= 3.4.3).

---

### PY-HTTP-REDIR-003: Redirect Behavior Must Match Credential Risk
Severity: **High** (credentials + untrusted URL), otherwise **Low/Medium**

Required:
- MUST disable redirects by default for user-controllable URLs or validate redirect targets per hop.
- MUST prevent tokens/secrets from "traveling" to foreign hosts (e.g., by manually re-following with an allowlist).
- SHOULD understand and document:
  - `requests.request` has `allow_redirects=True` by default.
  - `httpx` has `follow_redirects=False` by default.
  - `aiohttp` has `allow_redirects=True` by default (HEAD default is `False`).
  - `urllib.request` has a redirect handler in the default opener (auto-handling is present).

Insecure patterns:
- `requests.get(user_url, headers={"Authorization": f"Bearer {token}"})` without redirect policy
- `aiohttp` requests with default redirects + session headers
- Manual redirect following without host allowlist

Fix:
```python
# requests: disable redirects when URL is untrusted
resp = requests.get(user_url, headers=headers, timeout=10, allow_redirects=False)

if resp.is_redirect:
    # Validate Location against allowlist, then re-request with controlled headers.
    loc = resp.headers.get("Location")
    # ... allowlist check ...
```

Detection hints:
- `rg -n "allow_redirects\s*=\s*True|follow_redirects\s*=\s*True"`
- `rg -n "Location\"]\"|\.history\b|next_request\b"` (redirect handling)
- `rg -n "Authorization\"\s*:\s*\"Bearer|access_token="`

Rationale: Default redirect mechanisms differ widely per library; this is a classic "oops" footgun when credentials are attached to requests.

---

### PY-HTTP-LOG-004: Tokens/Secrets MUST NOT End Up in URLs/Logs
Severity: **High** (always)

Required:
- MUST send access tokens preferably in the `Authorization: Bearer ...` header; query parameters are a last resort because URLs are very easily logged.
- MUST redact tokens/passwords from logs (URLs, headers).
- SHOULD configure `requests-cache` so that sensitive data is not persisted (ignored_parameters).

Insecure patterns:
- `...?access_token=...` or `...?token=...` in URL
- Logging: `logger.info(url)` when URL carries secrets
- Caching responses with auth data in shared cache

Fix:
```python
headers = {"Authorization": f"Bearer {token}"}
# Avoid logging full URL if it might include sensitive params.
logger.info("Fetching endpoint", extra={"host": parsed.hostname})
```

Detection hints:
- `rg -n "access_token=|api_key=|token=|password="`
- `rg -n "logger\.(info|debug|warning)\(.*(http://|https://)"`
- `rg -n "Authorization\"\s*:\s*\"Bearer"`

Rationale: RFC 6750: Clients SHOULD use the `Authorization` header; the URI query method SHOULD NOT be used because URLs are likely to be logged. requests-cache documents that it ignores sensitive fields by default.

---

### PY-HTTP-TIME-005: Timeouts Are Mandatory in Automation
Severity: **Medium** (local), **High** (CI/Pipeline)

Required:
- MUST set `timeout=` for `requests` when the tool cannot afford to hang interactively (CI/pipeline). requests has no timeouts "by default".
- SHOULD for `httpx` choose the default (5s inactivity timeout) deliberately; increase for slow APIs.
- SHOULD for `aiohttp` choose the default total timeout (300s) deliberately; for CI it is often too long.
- MUST set timeout for `urllib.request.urlopen` or make the global socket default deliberate (default is "global default timeout", initially `None` = no timeout).

Insecure patterns:
- `requests.get(url)` without `timeout=`
- `urllib.request.urlopen(url)` without `timeout=`
- `timeout=None` in contexts that do not deliberately need "infinite"
- "retry loops" without backoff + without cutoff

Fix:
```python
# requests
resp = requests.get(url, timeout=(3.05, 30))  # connect, read

# httpx
resp = httpx.get(url, timeout=httpx.Timeout(10.0))

# urllib
with urllib.request.urlopen(url, timeout=10) as r:
    data = r.read(1024 * 1024)
```

Detection hints:
- `rg -n "requests\.(get|post|request)\("` and check whether `timeout=` is missing
- `rg -n "urllib\.request\.urlopen\("` and check whether `timeout=` is missing
- `rg -n "timeout\s*=\s*None"`

Rationale: HTTPX API shows default `timeout=Timeout(timeout=5.0)` and `follow_redirects=False`. HTTPX documents that it sets timeouts "by default" while requests does not. aiohttp documents default total timeout of 300s. `urllib.request.urlopen` uses global default timeout; `socket.getdefaulttimeout()` is initially `None` (no timeout).

---

### PY-HTTP-MEM-006: Response Parsing MUST Respect Memory Limits
Severity: **Medium** (local), **High** (untrusted endpoints / large files)

Required:
- MUST use streaming or size limits for potentially large bodies (not blindly `resp.content`, `resp.text`, `resp.json()`).
- SHOULD check `Content-Length` (if present) upfront, but do not rely on it.
- MUST enforce a max size for JSON from untrusted endpoints.

Insecure patterns:
- `data = response.json()` from untrusted URL without limit
- `content = response.content` (requests) / `await resp.read()` (aiohttp) without limits

Fix:
```python
MAX = 10 * 1024 * 1024
with requests.get(url, stream=True, timeout=30) as r:
    r.raise_for_status()
    total = 0
    chunks = []
    for chunk in r.iter_content(chunk_size=64 * 1024):
        if not chunk:
            continue
        total += len(chunk)
        if total > MAX:
            raise ValueError("response too large")
        chunks.append(chunk)
    body = b"".join(chunks)
```

Detection hints:
- `rg -n "\.json\(\)|\.content\b|\.text\b"`
- `rg -n "stream\s*=\s*True"` (if missing, and response can be large)
- `rg -n "await\s+resp\.read\("` (aiohttp)

---

### PY-HTTP-PIN-007: CA/Cert Pinning Is Almost Always Overkill
Severity: **N/A** (default), **Medium** (only for high-risk threat model)

Required:
- MUST NOT recommend pinning as a standard.
- MAY recommend pinning **only** when the tool must run in a "hostile environment" (e.g., targeted MitM threats) and certificate agility/rotation is controlled.
- MUST warn that pinning frequently creates more risk than reward (operational fragility).

Fix:
```python
# Default: rely on standard PKI verification (verify=True).
# Only implement pinning in explicitly justified threat models.
```

Detection hints:
- `rg -n "fingerprint|pinning|public key pin|cert pin"` (only if actually implemented)

Rationale: OWASP emphasizes that pinning creates more risk than reward in nearly all cases, and that the WebPKI ecosystem has improved dramatically.

---

### PY-HTTP-CACHE-008: `requests-cache` — Cache Can Be Tampered With If in CWD/Shared Dir
Severity: **Medium** (shared runners / multi-user), **Low** (single-user local)

Required:
- MUST choose the cache path so that it is not world-writable/shared.
- SHOULD not cache in the project CWD when CWD in CI can be influenced by untrusted code.
- SHOULD use `ignored_parameters` to prevent credentials from being persisted (though some are ignored by default).
- SHOULD prefer `use_cache_dir=True` or a per-user directory.

Insecure patterns:
- `requests_cache.CachedSession('http_cache')` → defaults to the current working directory.
- Cache in `/tmp/...` or a shared directory without a permissions concept

Fix:
```python
import requests_cache
from pathlib import Path

cache_dir = Path.home() / ".cache" / "mytool"
cache_dir.mkdir(parents=True, exist_ok=True)

session = requests_cache.CachedSession(
    str(cache_dir / "http_cache"),
    backend="sqlite",
    ignored_parameters=["Authorization", "access_token", "X-API-KEY"],
)
```

Detection hints:
- `rg -n "import\s+requests_cache|CachedSession\(|install_cache\("`
- `rg -n "backend\s*=\s*['\"](sqlite|filesystem)['\"]"`

Rationale: requests-cache: default backend is SQLite. SQLite backend: default `http_cache.sqlite` in current working directory. requests-cache Security Guide documents which sensitive parameters/headers are ignored by default.

---

### PY-HTTP-ASYNC-009: httpx Async + anyio TaskGroup — Exceptions Must Not Be Buried
Severity: **Medium** (when error handling is sloppy), otherwise **Low**

Required:
- MUST NOT start "fire-and-forget" HTTP tasks without propagating/handling exceptions.
- MUST handle `ExceptionGroup` correctly with anyio TaskGroups (Python 3.11+) so that root cause remains visible.
- SHOULD NOT have `except Exception: pass` in background tasks if it bypasses security/validation.

Insecure patterns:
- `asyncio.gather(..., return_exceptions=True)` without evaluation
- anyio TaskGroup, but task exceptions are swallowed in the task itself
- blanket `except Exception: ...` without re-raising

Fix:
```python
import anyio
import httpx

async def fetch(client: httpx.AsyncClient, url: str) -> str:
    r = await client.get(url)
    r.raise_for_status()
    return r.text

async def main(urls: list[str]) -> list[str]:
    results: list[str] = []
    async with httpx.AsyncClient(timeout=10.0) as client:
        async with anyio.create_task_group() as tg:
            for u in urls:
                tg.start_soon(_collect, results, client, u)
    return results

async def _collect(results, client, u):
    # do not swallow exceptions here
    results.append(await fetch(client, u))
```

Detection hints:
- `rg -n "anyio\.create_task_group\("`
- `rg -n "asyncio\.gather\(.*return_exceptions\s*=\s*True"`
- `rg -n "except\s+Exception\s*:\s*pass"`

Rationale: AnyIO documents that TaskGroup propagates multiple exceptions as `ExceptionGroup`. HTTPX API defaults (timeout/redirects etc.) are explicit; AsyncClient uses the same defaults.

---

### PY-HTTP-RETRY-010: urllib3 Retries/Redirects Can Create Side Effects
Severity: **Medium** (when non-idempotent requests), **Low** (read-only GET)

Required:
- MUST report when code configures urllib3 (or requests adapters) retries such that non-idempotent requests can be sent multiple times.
- SHOULD know defaults: urllib3 retries requests 3 times by default and follows up to 3 redirects.
- SHOULD restrict retries to idempotent methods (GET/HEAD/OPTIONS/PUT/DELETE etc.) and be very deliberate for POST/PATCH.

Insecure patterns:
- `urllib3.request(..., retries=10)` on POST without idempotency keys
- Requests `HTTPAdapter(max_retries=Retry(...))` without method filtering

Fix:
```python
import urllib3
from urllib3.util.retry import Retry

retries = Retry(
    total=3,
    # keep retries to idempotent methods only (default behavior is designed around that)
)
http = urllib3.PoolManager(retries=retries)

resp = http.request("GET", url, timeout=urllib3.Timeout(connect=3.0, read=30.0))
```

Detection hints:
- `rg -n "urllib3\.(request|PoolManager)\("`
- `rg -n "Retry\(|max_retries\s*="`

Rationale: urllib3 docs: default retries 3 and up to 3 redirects; "can automatically retry idempotent requests".

## What NOT to Report for HTTP-Client CLI/Script Tools

- **SSRF** if the URL is **hardcoded** (e.g., fixed API endpoint) and does not come from untrusted sources.
- **CA pinning missing** as a standard: pinning is mostly not useful and should not be recommended as a default.
- **CORS/CSRF/Session Cookies**: irrelevant for CLI HTTP clients.
- **Redirects per se**: only report if credentials are involved or the URL is untrusted (otherwise it is normal).
- **requests-cache "insecure" as a blanket statement**: only report if the cache path/permissions are problematic or credentials can be persisted.

## Practical Scanning Heuristics

High-signal patterns to search for:
- TLS off: `verify=False`, `ssl=False`, `_create_unverified_context`, `CERT_NONE`, `check_hostname=False`
- Untrusted URL fetch: `requests.get(url)`/`httpx.get(url)`/`urlopen(url)` where `url` is not a literal
- Missing timeout: requests calls without `timeout=`; urllib `urlopen` without `timeout=`
- Redirects enabled: `allow_redirects=True` / `follow_redirects=True` + auth header
- Caching: `requests_cache.install_cache` / `CachedSession('http_cache')` (CWD default)
- Retry customization: `urllib3` retries / requests adapters

Low-signal patterns (report only if relevant):
- `trust_env=True` (default in httpx; can be fine, becomes risky if ENV is untrusted)
- `.json()` calls (only relevant with untrusted endpoints + no size limits)
- Logging of URLs (only relevant if tokens/secrets are possible)

## Sources

- Requests API docs (allow_redirects default True; verify default True; head default allow_redirects False): https://requests.readthedocs.io/en/latest/api/
- Requests advanced usage (REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE; verify default True; verify=False risk): https://requests.readthedocs.io/en/master/user/advanced/
- HTTPX API (defaults: timeout=5s; follow_redirects=False; verify=True; trust_env=True): https://www.python-httpx.org/api/
- HTTPX timeouts: https://www.python-httpx.org/advanced/timeouts/
- HTTPX quickstart redirects note: https://www.python-httpx.org/quickstart/
- aiohttp SSL behavior (strict by default, ssl=False disables): https://docs.aiohttp.org/en/stable/client_advanced.html
- aiohttp default timeouts (total 300s): https://docs.aiohttp.org/en/stable/client_quickstart.html
- aiohttp allow_redirects defaults: https://docs.aiohttp.org/en/stable/client_reference.html
- urllib.request default timeout behavior (uses global default if not specified): https://docs.python.org/3/library/urllib.request.html
- socket default timeout is None (no timeout at import): https://docs.python.org/3/library/socket.html
- PEP 476 / What's New 3.4.3 (cert & hostname verification by default): https://peps.python.org/pep-0476/
- OWASP SSRF: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- AWS/GCP metadata endpoints (risk for SSRF in cloud contexts): https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
- RFC 6750 (Bearer tokens; query parameter SHOULD NOT due to logging risk): https://datatracker.ietf.org/doc/html/rfc6750
- requests-cache docs (default backend SQLite; default path in CWD; security/ignored parameters): https://requests-cache.readthedocs.io/en/stable/user_guide/backends.html
- AnyIO task groups and ExceptionGroup behavior: https://anyio.readthedocs.io/en/stable/tasks.html
- urllib3 default retries/redirects: https://urllib3.readthedocs.io/en/stable/user-guide.html

## Rule Checklist — Did you check all of these?

Before finalizing the report, verify each rule was considered:

| Rule-ID | Topic | Checked? |
|---|---|---|
| PY-HTTP-SSRF-001 | SSRF when URL is untrusted | ☐ |
| PY-HTTP-TLS-002 | TLS verification not disabled | ☐ |
| PY-HTTP-REDIR-003 | Redirect behavior vs credential risk | ☐ |
| PY-HTTP-LOG-004 | Tokens/secrets not in URLs or logs | ☐ |
| PY-HTTP-TIME-005 | Timeouts mandatory in automation | ☐ |
| PY-HTTP-MEM-006 | Response parsing respects memory limits | ☐ |
| PY-HTTP-PIN-007 | CA/cert pinning overkill check | ☐ |
| PY-HTTP-CACHE-008 | requests-cache tamper risk | ☐ |
| PY-HTTP-ASYNC-009 | httpx async exception handling | ☐ |
| PY-HTTP-RETRY-010 | urllib3 retry side effects | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
