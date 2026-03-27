# Python FastAPI Security Reference

This document is a **security reference** for Python FastAPI applications deployed as Home Assistant add-ons or standalone Docker containers on a local LAN without default internet exposure.

It is written as a set of **normative requirements** ("MUST/SHOULD/MAY") plus **audit rules** (what bad patterns look like, how to detect them, and how to fix/mitigate them).

## Overview

### Threat Model

- **Deployment:** Single-user FastAPI app as Home Assistant add-on or standalone Docker on local LAN
- **Trust boundary:** Local user/admin; browser on same LAN
- **Network exposure:** Local-only by default (no direct internet exposure)
- **Severity calibration:** Injection and CORS issues are Medium in local context; they escalate to High when the app is exposed via reverse proxy or port-forwarding

### Scope

This document covers:
- SQL injection via raw SQL or `text()` with interpolated values
- Path traversal and resource exhaustion in file uploads
- CORS misconfiguration enabling token exfiltration from browsers
- Overly verbose exception and error responses leaking internals
- Unsafe dynamic SQL for schema changes
- Mis-ordered middleware weakening CORS or host protections
- Unsanitized API docs UI loaded from third-party CDNs without integrity guarantees

---

## Rules (Generation + Audit)

### FASTAPI-INJECT-001: SQL Injection via `text()` and f-Strings

Severity: **High** (local DB compromise, token theft)

Required:
- MUST avoid interpolating untrusted data into raw SQL; use parameterized queries.

Insecure patterns:
- `text(f"SELECT * FROM table WHERE name = '{user_input}'")`
- `execute(f"SELECT ... WHERE id = {user_id}")`
- String concatenation with SQL keywords and user values

Fix:
```python
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter()

@router.get("/devices/search")
async def search_devices(q: str, db: AsyncSession = Depends(get_db)):
    sql = text("""
        SELECT *
        FROM devices
        WHERE name ILIKE :pattern
        ORDER BY created_at DESC
    """)
    result = await db.execute(sql, {"pattern": f"%{q}%"})
    return [dict(row) for row in result]
```

Detection hints (review every match manually):
- `rg -n "text\s*\(\s*f['\"]" -g'*.py'`
  — Any `text(f"...")` or `text(f'...')` call — single or double quotes, optional whitespace
- `rg -n "execute\s*\(\s*text\s*\(\s*f['\"]" -g'*.py'`
  — High-signal: `execute(text(f"..."))` patterns — especially dangerous with DDL or untrusted identifiers
- `rg -n "execute\s*\(\s*f['\"]" -g'*.py'`
  — Direct `execute(f"...")` without `text()` wrapper — still raw SQL
- `rg -n "f['\"][^'\"]*\b(SELECT|UPDATE|DELETE|INSERT|ALTER TABLE|CREATE TABLE|DROP TABLE|TRUNCATE TABLE)" -g'*.py'`
  — Any f-string containing SQL keywords; check whether untrusted variables are interpolated
- `rg -n "SELECT .*\+" -g'*.py' | rg "FROM|WHERE|INSERT|UPDATE|DELETE"`
  — Legacy: string concatenation with SELECT ... +

Rationale: SQLAlchemy explicitly recommends using bound parameters for any textual SQL, because interpolating Python values directly into SQL strings allows attackers to alter the query structure.

---

### FASTAPI-CORS-001: `allow_origins="*"` with Credentials

Severity: **Medium** (LAN-scoped token theft from browser)

Required:
- MUST NOT combine `allow_origins=["*"]` with `allow_credentials=True`.

Insecure patterns:
- Wildcard origins with credentials in CORSMiddleware configuration
- Any CORS policy treating every origin as trusted while sending credentials

Fix:
```python
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

TRUSTED_ORIGINS = [
    "http://homeassistant.local:8123",
    "http://localhost:8123",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=TRUSTED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)
```

Detection hints:
- `rg -n "allow_origins=\[\s*\"\*\"\s*\]" -n app | rg "allow_credentials=True"`

Rationale: In a browser context, a wildcard CORS policy with credentials effectively treats any website the user visits as a trusted origin, enabling malicious pages to issue authenticated requests.

---

### FASTAPI-FILE-001: Insecure File Uploads (Size Limits & Path Traversal)

Severity: **High** (disk exhaustion, arbitrary file overwrite/read inside container)

Required:
- MUST enforce size limits and safe paths for uploads.
- MUST sanitize or replace filenames.

Insecure patterns:
- No size checks on uploaded files
- Raw filename used in path construction
- User-controlled paths joined with upload directory
- `os.path.join(UPLOAD_DIR, file.filename)`

Fix:
```python
from fastapi import APIRouter, File, UploadFile, HTTPException
from starlette.status import HTTP_400_BAD_REQUEST, HTTP_413_REQUEST_ENTITY_TOO_LARGE
from pathlib import Path
import secrets

router = APIRouter()
BASE_UPLOAD_DIR = Path("/data/uploads").resolve()
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB
ALLOWED_CONTENT_TYPES = {"image/jpeg", "image/png"}

@router.post("/upload")
async def upload(file: UploadFile = File(...)):
    if file.content_type not in ALLOWED_CONTENT_TYPES:
        raise HTTPException(
            status_code=HTTP_400_BAD_REQUEST,
            detail="Unsupported file type",
        )

    tmp_name = f"upload-{secrets.token_hex(16)}"
    dest = (BASE_UPLOAD_DIR / tmp_name).with_suffix(Path(file.filename).suffix)
    dest.parent.mkdir(parents=True, exist_ok=True)

    size = 0
    with dest.open("wb") as out:
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                dest.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="File too large",
                )
            out.write(chunk)

    return {"stored_as": str(dest.relative_to(BASE_UPLOAD_DIR)), "size": size}
```

Detection hints:
- `rg -n "UploadFile\s*=\s*File\("`
- `rg -n "os\.path\.join\(.*file\.filename"`
- `rg -n "await file.read\(\)"`

Rationale: Without basic file upload hardening (size limits, path canonicalization, and safe filenames), even a local-only API can be abused to fill disks or access sensitive files inside the container filesystem.

---

### FASTAPI-ERROR-001: Overly Broad Exception Handlers Leaking Internals

Severity: **Medium** (leaks stack traces, internal paths, secrets in error messages)

Required:
- MUST avoid returning raw exception messages or tracebacks to clients from broad handlers.

Insecure patterns:
- Catch-all `@app.exception_handler(Exception)` that serializes exception details
- Responses that echo `str(exc)` or `repr(exc)` to the client
- `traceback.format_exc()` included in responses

Fix:
```python
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

app = FastAPI()

class AppError(Exception):
    def __init__(self, message: str, code: str, status_code: int = 400):
        self.message = message
        self.code = code
        self.status_code = status_code
        super().__init__(message)

@app.exception_handler(AppError)
async def app_error_handler(request: Request, exc: AppError):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.code, "message": exc.message},
    )

@app.exception_handler(StarletteHTTPException)
async def http_error_handler(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": "http_error", "message": exc.detail},
    )

@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={"error": "validation_error", "message": "Invalid request"},
    )

@app.exception_handler(Exception)
async def internal_error_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"error": "internal_error", "message": "Internal server error"},
    )
```

Detection hints:
- `rg -n "@app\.exception_handler\(Exception\)"`
- `rg -n "str\(exc\)" | rg "JSONResponse|PlainTextResponse"`
- `rg -n "traceback\.format_exc"`

Rationale: Broad exception handlers that serialize raw exception messages, paths, or traces into HTTP responses give attackers insight into internal structure and sometimes secrets.

---

### FASTAPI-INFO-001: API Version and Internal Path Disclosure

Severity: **Low-Medium** (helps targeted exploitation and fingerprinting)

Required:
- SHOULD avoid exposing detailed internal path layouts or full semantic version strings on unauthenticated endpoints.

Insecure patterns:
- Root endpoints returning version fields with build metadata
- Public responses exposing internal/admin route paths
- Debug endpoints without authentication

Fix:
```python
from fastapi import FastAPI, Depends

app = FastAPI()

ADDON_NAME = "ha-automation-addon"
ADDON_VERSION = "1.4"  # Major.minor only

def admin_auth():
    ...

@app.get("/")
async def root():
    return {"name": ADDON_NAME, "status": "ok"}

@app.get("/admin/meta", dependencies=[Depends(admin_auth)])
async def admin_meta():
    return {
        "name": ADDON_NAME,
        "version": ADDON_VERSION,
        "features": ["lights", "climate"],
    }
```

Detection hints:
- `rg -n "@app\.get\(\"/\""`
- `rg -n "\"version\"\s*:"`
- `rg -n "\"/admin" | rg -v "dependencies="`
- `rg -n "/internal"`

Rationale: Gratuitous exposure of internal paths, versions, and debug endpoints on public routes lowers the effort needed for a capable attacker to chain other vulnerabilities.

---

### FASTAPI-INJECT-002: Unsafe Dynamic SQL for Schema Changes

Severity: **High** (arbitrary SQL execution)

Required:
- MUST avoid constructing DDL (e.g., `ALTER TABLE`) with untrusted identifiers.
- SHOULD restrict such operations to controlled migrations.

Insecure patterns:
- `text(f"ALTER TABLE {table} ADD COLUMN {column} {type_}")`
- Interpolated table/column names in DDL statements
- Dynamic schema modification endpoints

Fix:
```python
from fastapi import APIRouter, HTTPException
from sqlalchemy import text

router = APIRouter(prefix="/admin")

ALLOWED_TABLES = {"device_state", "sensor_history"}
ALLOWED_TYPES = {"TEXT", "INTEGER", "REAL"}

@router.post("/add-metadata-column")
async def add_metadata_column(table: str, column: str):
    if table not in ALLOWED_TABLES:
        raise HTTPException(status_code=400, detail="Unsupported table")
    if not column.isidentifier():
        raise HTTPException(status_code=400, detail="Invalid column name")

    sql = text(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
    await db.execute(sql)
    return {"status": "ok"}
```

Detection hints:
- `rg -n "ALTER TABLE .*{"`
- `rg -n "CREATE TABLE .*{"`
- `rg -n "DROP TABLE .*{"`
- `rg -n "text\(\s*\".*ALTER TABLE"`
- `rg -n "execute\(\s*\".*DROP TABLE"`

Rationale: Dynamic schema modification endpoints built on interpolated identifiers blur the line between application logic and a SQL console, dramatically increasing the blast radius of any compromise.

---

### FASTAPI-CONFIG-001: Middleware Ordering (CORS, Auth, Trusted Host)

Severity: **Medium** (CORS bypass or broken preflight, host checks not applied)

Required:
- SHOULD register middleware in an order that ensures CORS runs early and host checks are not skipped.

Insecure patterns:
- Authentication middleware registered before CORS middleware
- CORS middleware registered last (after auth that may short-circuit)
- Missing TrustedHostMiddleware when exposed to the internet

Fix:
```python
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware.authentication import AuthenticationMiddleware

app = FastAPI()

# CORS first - ensures preflight and error responses carry CORS headers
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://homeassistant.local:8123"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Then host header checks
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["homeassistant.local", "localhost", "127.0.0.1"],
)

# Then authentication/authorization
app.add_middleware(AuthenticationMiddleware, backend=MyBackend())
```

Detection hints:
- `rg -n "app.add_middleware"`
- `rg -n "AuthenticationMiddleware"`
- `rg -n "CORSMiddleware"`

Rationale: Misordered middleware can unintentionally disable CORS on error paths or skip host header checks, undermining otherwise correct configurations.

---

### FASTAPI-DOCS-001: External Swagger/ReDoc CDN Scripts without SRI

Severity: **Medium** (untrusted JS execution in browser)

Required:
- SHOULD self-host API docs assets or pin CDN versions with Subresource Integrity (SRI) where supported.

Insecure patterns:
- `get_swagger_ui_html()` with external CDN URLs
- External script tags without `integrity` attribute
- `unpkg.com`, `cdnjs.cloudflare.com` for runtime dependencies

Fix:
```python
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.openapi.docs import get_swagger_ui_html

app = FastAPI(docs_url=None)
app.mount("/static", StaticFiles(directory="./static"), name="static")

@app.get("/docs", include_in_schema=False)
async def custom_docs():
    return get_swagger_ui_html(
        openapi_url=app.openapi_url,
        title="Addon Docs",
        swagger_js_url="/static/swagger-ui-bundle.js",
        swagger_css_url="/static/swagger-ui.css",
    )
```

Detection hints:
- `rg -n "swagger_js_url=\"https?://"`
- `rg -n "redoc_js_url=\"https?://"`
- `rg -n "<script[^>]+src=\"https?://[^\"]+swagger" | rg -v "integrity="`

Rationale: Loading documentation UIs from third-party CDNs without integrity checks means arbitrary external JavaScript can run with access to local tokens and API responses.

---

## What NOT to Report

These findings are **out of scope** for a single-user, non-internet-exposed Home Assistant add-on:

- **Missing rate limiting** on local endpoints not directly exposed to the internet
- **HTTPS enforcement** for local LAN-only access where TLS is handled by Ingress or reverse proxy
- **CSRF protection** for local deployments without browser-based cross-origin sessions
- **Auth middleware** when authentication is handled by HA Ingress in add-on mode
- **Non-critical informational headers** (e.g., Strict-Transport-Security) on HTTP LAN services where TLS termination happens elsewhere
- **Debug logging** at INFO level without sensitive data when logs stay in the local container

---

## Sources

- FastAPI Security Hardening: https://www.redveil.ai/additional-resources/hardening/fastapi-security-hardening
- FastAPI Security Best Practices: https://pythonexplained.tech/fastapi-security-best-practices-for-python-web-apps/
- SQLAlchemy SQL Injection: https://stackoverflow.com/questions/6501583/sqlalchemy-sql-injection
- SQLAlchemy Raw Query Vulnerability: https://sourcery.ai/vulnerabilities/python-sqlalchemy-security-sqlalchemy-execute-raw-query
- FastAPI CORS Documentation: https://fastapi.tiangolo.com/tutorial/cors/
- OWASP File Upload Cheat Sheet: https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/File_Upload_Cheat_Sheet.md
- FastAPI Error Handling: https://fastapi.tiangolo.com/tutorial/handling-errors/
- FastAPI Custom Docs UI Assets: https://fastapi.tiangolo.com/how-to/custom-docs-ui-assets/
- OWASP Subresource Integrity: https://owasp.org/www-community/controls/SubresourceIntegrity

---

## Rule Checklist

| Rule ID | Title | Checked? |
|---|---|---|
| FASTAPI-INJECT-001 | SQL Injection via text() and f-Strings | ☐ |
| FASTAPI-CORS-001 | allow_origins="*" with Credentials | ☐ |
| FASTAPI-FILE-001 | Insecure File Uploads (Size Limits & Path Traversal) | ☐ |
| FASTAPI-ERROR-001 | Overly Broad Exception Handlers Leaking Internals | ☐ |
| FASTAPI-INFO-001 | API Version and Internal Path Disclosure | ☐ |
| FASTAPI-INJECT-002 | Unsafe Dynamic SQL for Schema Changes | ☐ |
| FASTAPI-CONFIG-001 | Middleware Ordering (CORS, Auth, Trusted Host) | ☐ |
| FASTAPI-DOCS-001 | External Swagger/ReDoc CDN Scripts without SRI | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
