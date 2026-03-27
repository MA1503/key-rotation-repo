# TypeScript React Security Reference (Vite, FastAPI Static Hosting)

This document is a **security reference** for TypeScript React applications built with Vite and served as static files from a FastAPI backend (or Home Assistant add-on).

It is written as a set of **normative requirements** ("MUST/SHOULD/MAY") plus **audit rules** (what bad patterns look like, how to detect them, and how to fix/mitigate them).

## Overview

### Threat Model

- **Deployment:** React SPA served as static files from FastAPI backend or HA Ingress
- **Trust boundary:** Single local user; browser on trusted home LAN
- **Network exposure:** Local-only by default
- **Severity calibration:** XSS is Medium (not High) in local single-user context; localStorage misuse is Low unless auth tokens are stored there

### Scope

This document covers:
- XSS via HTML injection sinks (dangerouslySetInnerHTML, innerHTML, document.write)
- Sensitive data in web storage (localStorage/sessionStorage)
- External scripts and styles without SRI
- Vite environment variables and secret exposure
- API client auth and URL hygiene
- Sensitive data in console.log
- PII in React key props
- Third-party npm dependency risks

---

## Rules (Generation + Audit)

### REACT-TS-XSS-001: Unsafe HTML Injection Sinks

Severity: **Medium** (local single-user; XSS enables code execution, data theft, and session abuse)

Required:
- MUST NOT pass untrusted data into `dangerouslySetInnerHTML`, `innerHTML`, or `document.write`.

Insecure patterns:
```tsx
// Directly injecting untrusted HTML
export function Comment({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

// Manipulating innerHTML directly
export function RenderSnippet({ html }: { html: string }) {
  const ref = React.useRef<HTMLDivElement | null>(null);
  React.useEffect(() => {
    if (ref.current) {
      ref.current.innerHTML = html;
    }
  }, [html]);
  return <div ref={ref} />;
}

// Legacy sink
function legacyRender(html: string) {
  document.write(`<div>${html}</div>`);
}
```

Fix:
```tsx
import React from "react";
import DOMPurify from "dompurify";

interface SafeCommentProps {
  html: string;
}

// Safer: sanitize explicitly and centralize the pattern
export function SafeComment({ html }: SafeCommentProps) {
  const sanitized = React.useMemo(
    () => DOMPurify.sanitize(html, { USE_PROFILES: { html: true } }),
    [html],
  );
  return <div dangerouslySetInnerHTML={{ __html: sanitized }} />;
}

// Preferred: use normal React rendering when HTML is not required
interface PlainCommentProps {
  text: string;
}

export function PlainComment({ text }: PlainCommentProps) {
  return <p>{text}</p>; // React escapes output by default
}
```

Detection hints:
- `rg "dangerouslySetInnerHTML" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "\.innerHTML\s*=" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "document\.write" src --glob '*.{ts,tsx,js,jsx}'`

Rationale: Direct HTML injection bypasses React's automatic escaping and is a leading cause of XSS in React apps, even if the app is only used locally.

---

### REACT-TS-STORAGE-001: Storing Sensitive Data in Web Storage

Severity: **Medium** (XSS or local malware can read storage and reuse tokens/credentials)

Required:
- MUST NOT store authentication tokens, refresh tokens, API keys, passwords, or other credentials in `localStorage`/`sessionStorage`.

Insecure patterns:
```ts
// Persisting bearer token in localStorage
export function saveAuthToken(token: string) {
  localStorage.setItem("auth_token", token);
}

export function loadAuthToken(): string | null {
  return localStorage.getItem("auth_token");
}

// Storing basic auth-style credentials
export function saveCredentials(username: string, password: string) {
  sessionStorage.setItem("basic_user", username);
  sessionStorage.setItem("basic_pass", password);
}
```

Fix:
```ts
// Keep short-lived tokens in memory only
let inMemoryToken: string | null = null;

export function setInMemoryToken(token: string | null) {
  inMemoryToken = token;
}

export function getInMemoryToken(): string | null {
  return inMemoryToken;
}

// Use HttpOnly cookie managed by backend
export async function fetchUserProfile(): Promise<Response> {
  return fetch("/api/profile", {
    method: "GET",
    credentials: "include",
  });
}

// Safe uses of localStorage (non-sensitive UI preferences)
interface UiSettings {
  theme: "light" | "dark";
  sidebarOpen: boolean;
}

const SETTINGS_KEY = "ui_settings_v1";

export function saveUiSettings(settings: UiSettings) {
  localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
}

export function loadUiSettings(): UiSettings | null {
  const raw = localStorage.getItem(SETTINGS_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as UiSettings;
  } catch {
    return null;
  }
}
```

Detection hints:
- `rg "localStorage" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "sessionStorage" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "token" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "password|passwd|secret" src --glob '*.{ts,tsx,js,jsx}'`

Rationale: Web storage is fully readable from any script running in the origin (including injected XSS), so persisting tokens or credentials there enlarges the attack window.

---

### REACT-TS-DEPS-001: External Scripts and Styles without SRI

Severity: **Medium** (CDN compromise leads to hostile scripts regardless of local-only deployment)

Required:
- SHOULD avoid external CDN scripts/styles for runtime dependencies.
- If used, MUST include Subresource Integrity (SRI) and pin versions.

Insecure patterns:
```html
<!-- External script without integrity or explicit version pinning -->
<script src="https://cdn.example.com/library/latest/library.min.js"></script>

<!-- External stylesheet without SRI -->
<link rel="stylesheet" href="https://cdn.example.com/css/theme.css" />
```

Fix:
```html
<!-- Prefer bundling via Vite (no runtime CDN) -->

<!-- If CDN is unavoidable, use SRI with pinned version -->
<script
  src="https://cdn.example.com/library/1.2.3/library.min.js"
  integrity="sha384-AbCdEf1234567890AbCdEf1234567890AbCdEf1234567890AbCdEf1234567890"
  crossorigin="anonymous"
></script>

<link
  rel="stylesheet"
  href="https://cdn.example.com/css/theme-1.2.3.css"
  integrity="sha384-0987654321fedcba0987654321fedcba0987654321fedcba0987654321fedcba"
  crossorigin="anonymous"
/>
```

Detection hints:
- `rg "<script[^>]*src=\"https?://" public index.html`
- `rg "<link[^>]*href=\"https?://" public index.html`
- `rg "<script" public index.html | rg "https?://" | rg -v "integrity="`
- `rg "<link" public index.html | rg "https?://" | rg -v "integrity="`

Rationale: Loading third-party scripts without integrity and version pinning lets any compromise of the CDN inject arbitrary JavaScript into the local app.

---

### REACT-TS-CONFIG-001: Vite Environment Variables and Secret Exposure

Severity: **Medium** (secrets embedded in bundle are readable via devtools)

Required:
- MUST NOT put secrets (API keys, database URLs, admin tokens) in `VITE_*` variables.

Insecure patterns:
```env
# .env
VITE_API_SECRET=super-secret-token
VITE_DATABASE_URL=postgres://user:pass@host:5432/db
VITE_ADMIN_PASSWORD=changeme
```

```ts
// Importing secrets into client bundle
const API_SECRET = import.meta.env.VITE_API_SECRET;
```

Fix:
```env
# .env (frontend)
# Safe: non-sensitive values only
VITE_API_BASE_URL=/api
VITE_APP_VERSION=1.0.0
VITE_FEATURE_FLAG_EXPERIMENTAL_UI=false

# Do NOT include server-only secrets here
# API_SECRET=...
# DATABASE_URL=...
```

```python
# backend/config.py (FastAPI side)
import os

API_SECRET = os.environ["API_SECRET"]
DATABASE_URL = os.environ["DATABASE_URL"]
```

```ts
// Frontend only needs the base URL, not secrets
export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "/api";

export async function getStatus(): Promise<Response> {
  return fetch(`${API_BASE_URL}/status`, {
    method: "GET",
    credentials: "include",
  });
}
```

Detection hints:
- `rg "VITE_" . --glob ".env*"`
- `rg "VITE_.*(SECRET|TOKEN|PASSWORD|PASS|KEY|DATABASE|DB)" . --glob ".env*"`
- `rg "import.meta.env" src --glob '*.{ts,tsx,js,jsx}'`

Rationale: All `VITE_*` variables end up in client bundles by design, so putting secrets there is equivalent to publishing them.

---

### REACT-TS-API-001: API Client Auth and URL Hygiene

Severity: **Medium** (tokens in URLs can be captured in logs, proxies, or history)

Required:
- MUST send tokens/auth in headers or cookies.
- MUST NOT include credentials or tokens in URLs or query parameters.
- MUST NOT persist auth tokens in web storage.

Insecure patterns:
```ts
// Token in URL (logged in proxies, browser history, server logs)
export async function fetchWithTokenInUrl(token: string) {
  return fetch(`/api/devices?token=${encodeURIComponent(token)}`);
}

// Token persisted in localStorage and reused
const token = localStorage.getItem("auth_token");

export async function fetchWithStoredToken() {
  return fetch("/api/devices", {
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });
}
```

Fix:
```ts
let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null) {
  inMemoryToken = token;
}

function getAuthHeaders(): HeadersInit {
  const headers: HeadersInit = { "Content-Type": "application/json" };
  if (inMemoryToken) {
    headers["Authorization"] = `Bearer ${inMemoryToken}`;
  }
  return headers;
}

// Token only in Authorization header
export async function fetchDevices(): Promise<Response> {
  return fetch("/api/devices", {
    method: "GET",
    headers: getAuthHeaders(),
    credentials: "include",
  });
}

// Pure cookie-based auth (no token handling in JS)
export async function fetchConfig(): Promise<Response> {
  return fetch("/api/config", {
    method: "GET",
    credentials: "include",
  });
}
```

Detection hints:
- `rg "token=" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "password=" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "Authorization" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "auth_token" src --glob '*.{ts,tsx,js,jsx}'`

Rationale: URLs and query strings are often logged, cached, or copied, so embedding tokens or credentials creates long-lived traces.

---

### REACT-TS-LOG-001: Sensitive Data in console.log

Severity: **Low-Medium** (logs visible to anyone with browser/host access)

Required:
- SHOULD avoid logging tokens, credentials, PII, or full backend responses.
- MUST strip such logs from production builds.

Insecure patterns:
```ts
// Logging raw token and user profile
export function debugAuth(token: string, user: unknown) {
  console.log("[DEBUG] Auth token:", token);
  console.log("[DEBUG] User data:", user);
}

// Logging full API responses
export async function fetchAndLog() {
  const res = await fetch("/api/devices");
  const json = await res.json();
  console.log("Devices response:", json);
  return json;
}
```

Fix:
```ts
const DEBUG_LOGGING_ENABLED = import.meta.env.DEV;

function safeLog(message: string, extra?: unknown) {
  if (!DEBUG_LOGGING_ENABLED) return;
  console.log(message, extra);
}

// Targeted, non-sensitive logging only
export function debugAuthSafe(userId: string) {
  safeLog("Auth success for user", { userId });
}

export async function fetchAndHandle() {
  const res = await fetch("/api/devices");
  if (!res.ok) {
    safeLog("Device fetch failed", { status: res.status });
  }
  return res.json();
}
```

Detection hints:
- `rg "console\." src --glob '*.{ts,tsx,js,jsx}'`
- `rg "console\.log\(.*token" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "console\.log\(.*password" src --glob '*.{ts,tsx,js,jsx}'`

Rationale: Excessive or sensitive logging can leak secrets and personal data through developer tools, captured logs, or shared debug output.

---

### REACT-TS-KEYS-001: PII in React key Props

Severity: **Low** (keys visible in React DevTools and error messages)

Required:
- SHOULD NOT use email addresses, full names, or other PII as `key` values.

Insecure patterns:
```tsx
interface User {
  id: string;
  email: string;
  fullName: string;
}

export function UserList({ users }: { users: User[] }) {
  return (
    <ul>
      {users.map((user) => (
        <li key={user.email}>{user.fullName}</li>
      ))}
    </ul>
  );
}
```

Fix:
```tsx
export function UserList({ users }: { users: User[] }) {
  return (
    <ul>
      {users.map((user) => (
        <li key={user.id}>{user.fullName}</li>
      ))}
    </ul>
  );
}
```

Detection hints:
- `rg "key=\{.*email" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "key=\{.*name" src --glob '*.{ts,tsx,js,jsx}'`

Rationale: While keys are not sent to the backend, they are visible in tooling and error output, so using direct PII increases accidental exposure during debugging or support.

---

### REACT-TS-DEPS-002: Third-Party npm Dependency Risks

Severity: **Medium** (malicious packages can execute arbitrary code at build and runtime)

Required:
- SHOULD minimize dependencies, pin versions, and review high-privilege packages.

Insecure patterns:
```json
{
  "dependencies": {
    "some-random-ui-lib": "^1.0.0",
    "dangerous-shell-wrapper": "^0.3.0"
  },
  "scripts": {
    "postinstall": "dangerous-shell-wrapper"
  }
}
```

Fix:
```json
{
  "dependencies": {
    "react": "^18.0.0",
    "react-dom": "^18.0.0",
    "dompurify": "^3.0.0"
  },
  "devDependencies": {
    "vite": "^6.0.0",
    "typescript": "^5.0.0"
  },
  "scripts": {
    "build": "vite build",
    "lint": "eslint src --ext .ts,.tsx"
  }
}
```

Detection hints:
- `rg "postinstall" package.json`
- `rg "preinstall" package.json`
- `rg "eval\(" node_modules --glob '*.{js,jsx,ts,tsx}'`
- `rg "new Function" node_modules --glob '*.{js,jsx,ts,tsx}'`
- `npm audit --production`

Rationale: Third-party dependencies expand the trusted code base, and compromised packages can run with the same privileges as your build and runtime environment.

---

### REACT-TS-STORAGE-002: localStorage/sessionStorage Content Review

Severity: **Low** (non-sensitive preferences acceptable; avoid security-relevant data)

Required:
- SHOULD limit stored data to non-sensitive preferences and small caches that can be safely cleared.

Insecure patterns:
```ts
// Caching entire API responses including PII
export async function getCachedDevices() {
  const cached = localStorage.getItem("devices_cache");
  if (cached) return JSON.parse(cached);

  const res = await fetch("/api/devices");
  const data = await res.json();
  localStorage.setItem("devices_cache", JSON.stringify(data));
  return data;
}
```

Fix:
```ts
interface DeviceSummary {
  id: string;
  name: string;
}

const DEVICES_CACHE_KEY = "devices_summary_cache_v1";

export async function getCachedDeviceSummaries() {
  const cached = localStorage.getItem(DEVICES_CACHE_KEY);
  if (cached) return JSON.parse(cached) as DeviceSummary[];

  const res = await fetch("/api/devices");
  const data = (await res.json()) as Array<{ id: string; name: string; secretKey?: string }>;

  // Store only minimal fields
  const summaries: DeviceSummary[] = data.map((d) => ({ id: d.id, name: d.name }));
  localStorage.setItem(DEVICES_CACHE_KEY, JSON.stringify(summaries));
  return summaries;
}

export function clearCachesOnLogout() {
  localStorage.removeItem(DEVICES_CACHE_KEY);
}
```

Detection hints:
- `rg "setItem\(" src --glob '*.{ts,tsx,js,jsx}'`
- `rg "cache" src --glob '*.{ts,tsx,js,jsx}'`

Rationale: Even if tokens are not stored, saving raw API responses with PII or secrets in web storage increases the blast radius of a compromise.

---

## What NOT to Report

These findings are generally **out of scope** for a local, single-user app:

- **Content-Security-Policy headers** (controlled by backend/Ingress, not React)
- **HTTPS-only cookie flags** (not applicable in local-only HTTP dev/prod)
- **CSRF tokens** (no multi-origin sessions on local deployments)
- **console.log calls** in development/debug mode (only flag production builds with sensitive data)
- **Non-sensitive configuration values** in `VITE_*` (base paths, UI flags, version strings)
- **Missing SRI** on purely local assets generated by Vite (no external hostnames)

---

## Sources

- Securely Using dangerouslySetInnerHTML in React: https://kitemetric.com/blog/safely-using-dangerouslysetinnerhtml-in-react
- Preventing XSS in React: https://pragmaticwebsecurity.com/articles/react-xss
- How to safely use dangerouslySetInnerHTML: https://deadsimplechat.com/blog/how-to-safely-use-dangerouslysetinnerhtml-in-react
- Vite Environment Variables: https://vitejs.dev/guide/env-and-mode
- Local Storage vs Cookies: https://auth0.com/blog/refresh-tokens-and-auth0
- Cybersecurity Review for React & Vite: https://snyk.io/blog/react-vite-security-best-practices
- OWASP XSS Prevention: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- DOMPurify: https://github.com/cure53/DOMPurify

---

## Rule Checklist

| Rule ID | Title | Checked? |
|---|---|---|
| REACT-TS-XSS-001 | Unsafe HTML Injection Sinks | ☐ |
| REACT-TS-STORAGE-001 | Storing Sensitive Data in Web Storage | ☐ |
| REACT-TS-DEPS-001 | External Scripts and Styles without SRI | ☐ |
| REACT-TS-CONFIG-001 | Vite Environment Variables and Secret Exposure | ☐ |
| REACT-TS-API-001 | API Client Auth and URL Hygiene | ☐ |
| REACT-TS-LOG-001 | Sensitive Data in console.log | ☐ |
| REACT-TS-KEYS-001 | PII in React key Props | ☐ |
| REACT-TS-DEPS-002 | Third-Party npm Dependency Risks | ☐ |
| REACT-TS-STORAGE-002 | localStorage/sessionStorage Content Review | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
