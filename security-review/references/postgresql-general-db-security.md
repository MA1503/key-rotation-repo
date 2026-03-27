# PostgreSQL Security Reference for Python Backends

This document is a **code-focused security reference** for operating **PostgreSQL** in **Python backend applications** (sync via `psycopg2`, async via `asyncpg`). It is formatted so that an automated review tool can derive clear check criteria and fix patterns.

**Scope:**
- Raw SQL (no ORM-specific rules), SQL injection, dynamic SQL building, migrations (Flyway-style), least privilege, secrets/DSN handling, audit logging, password storage with `pgcrypto`, Row-Level Security (RLS), pooling (PgBouncer & driver pools), and error exposure.
- PostgreSQL documentation refers to **current** versions (PostgreSQL 18.x documentation as of Feb 2026).

**Notation:**
- Rules have IDs in the format `PG-SEC-<CATEGORY>-001` (e.g., `PG-SEC-INJ-001`, `PG-SEC-PRIV-001`).
- Severity: **Critical / High / Medium / Low**.

## Rules: SQL Injection and Safe Query Composition

### Parameter Binding: psycopg2 (%s) vs asyncpg ($1)

`psycopg2` binds values via `%s` placeholders and a separate parameter tuple/dict; **never** through Python string formatting.
`asyncpg` uses `$1`, `$2`, … and passes arguments separately to `execute()/fetch*()`.

### PG-SEC-INJ-001 — No String Interpolation in psycopg2; Always Use %s + execute()
Severity: **Critical**

**Vulnerable (psycopg2):**
```python
user_id = request.args["user_id"]
cur.execute(f"SELECT * FROM users WHERE id = {user_id};")
```

**Fixed (psycopg2):**
```python
user_id = request.args["user_id"]
cur.execute("SELECT * FROM users WHERE id = %s;", (user_id,))
rows = cur.fetchall()
```

---

### PG-SEC-INJ-002 — No String Interpolation in asyncpg; Always Use $1 + Separate Args
Severity: **Critical**

**Vulnerable (asyncpg):**
```python
email = payload["email"]
row = await conn.fetchrow(f"SELECT * FROM users WHERE email = '{email}';")
```

**Fixed (asyncpg):**
```python
email = payload["email"]
row = await conn.fetchrow("SELECT * FROM users WHERE email = $1;", email)
```

---

### PG-SEC-INJ-003 — Never Quote Placeholders (`'%s'`/`'$1'`)
Severity: **High**

psycopg2 explicitly warns: do not put quotes around placeholders (e.g., `'%s'` is wrong) and never use `%`/`+` to merge values.

**Vulnerable (psycopg2):**
```python
cur.execute("SELECT * FROM users WHERE email = '%s';", (email,))
```

**Fixed (psycopg2):**
```python
cur.execute("SELECT * FROM users WHERE email = %s;", (email,))
```

---

### PG-SEC-INJ-004 — LIKE Wildcards Belong in the Parameter Value, Not the Query String
Severity: **High**

**Vulnerable (asyncpg):**
```python
term = payload["term"]
rows = await conn.fetch(f"SELECT * FROM products WHERE name ILIKE '%{term}%';")
```

**Fixed (asyncpg):**
```python
term = payload["term"]
rows = await conn.fetch("SELECT * FROM products WHERE name ILIKE $1;", f"%{term}%")
```

---

### PG-SEC-INJ-005 — LIKE with Backslashes: Set Explicit `ESCAPE ''`
Severity: **Medium**

Backslash is an escape character in `LIKE/ILIKE`; patterns with `\` can unexpectedly not match without correct `ESCAPE`.

**Vulnerable (psycopg2):**
```python
path = r"C:\Users\Bobby.Tables"
cur.execute("SELECT * FROM mytable WHERE path LIKE %s", (path,))
rows = cur.fetchall()   # may be empty even with matches
```

**Fixed (psycopg2):**
```python
path = r"C:\Users\Bobby.Tables"
cur.execute("SELECT * FROM mytable WHERE path LIKE %s ESCAPE ''", (path,))
rows = cur.fetchall()
```

---

### PG-SEC-INJ-006 — No Dynamic IN (...) Lists via String Join; Use Tuple Adaptation (psycopg2) or Arrays/ANY (asyncpg)
Severity: **High**

psycopg2 adapts Python tuples for `IN (...)` syntax — that is the safe way (instead of `",".join(...)`).

**Vulnerable (psycopg2):**
```python
ids = request.args.getlist("id")
cur.execute(f"SELECT * FROM orders WHERE id IN ({','.join(ids)});")
```

**Fixed (psycopg2):**
```python
ids = [int(x) for x in request.args.getlist("id")]
if not ids:
    rows = []
else:
    cur.execute("SELECT * FROM orders WHERE id IN %s;", (tuple(ids),))
    rows = cur.fetchall()
```

**Fixed (asyncpg):**
```python
ids = [int(x) for x in payload["ids"]]
rows = await conn.fetch("SELECT * FROM orders WHERE id = ANY($1::int[]);", ids)
```

## Rules: Dynamic Identifiers, Roles/Privileges, and Migrations

### PG-SEC-INJ-007 — Identifiers Never with %s/$1 Parameter Binding; Use psycopg2.sql.Identifier + SQL().format()
Severity: **Critical**

PostgreSQL identifiers (table/column names) **cannot** be bound as parameters; `psycopg2` points to `psycopg2.sql` for safe composition.

**Vulnerable (psycopg2):**
```python
table = request.args["table"]
cur.execute("SELECT * FROM %s WHERE id = %s;", (table, user_id))
```

**Fixed (psycopg2):**
```python
from psycopg2 import sql

table = request.args["table"]  # still: only allow from an allowlist!
query = sql.SQL("SELECT * FROM {} WHERE id = %s;").format(sql.Identifier(table))
cur.execute(query, (user_id,))
rows = cur.fetchall()
```

---

### PG-SEC-INJ-008 — For Dynamic Tables/Columns: Enforce an Allowlist Before Using Identifier()
Severity: **Critical**

**Vulnerable (psycopg2):**
```python
from psycopg2 import sql

sort_col = request.args["sort"]  # "price DESC; DROP TABLE users; --"
q = sql.SQL("SELECT * FROM products ORDER BY {}").format(sql.SQL(sort_col))
cur.execute(q)
```

**Fixed (psycopg2):**
```python
from psycopg2 import sql

allowed = {"price", "created_at", "name"}
sort_col = request.args.get("sort", "created_at")
if sort_col not in allowed:
    sort_col = "created_at"

q = sql.SQL("SELECT * FROM products ORDER BY {}").format(sql.Identifier(sort_col))
cur.execute(q)
```

---

### PG-SEC-INJ-009 — Build Qualified Names Structurally (`Identifier(schema, table)`), Not with String Concatenation
Severity: **High**

**Vulnerable (psycopg2):**
```python
schema = request.args["schema"]
table = request.args["table"]
cur.execute(f"SELECT * FROM {schema}.{table};")
```

**Fixed (psycopg2):**
```python
from psycopg2 import sql

schema = request.args["schema"]
table = request.args["table"]
q = sql.SQL("SELECT * FROM {}.{};").format(sql.Identifier(schema), sql.Identifier(table))
cur.execute(q)
```

### Migration Security (Flyway-style): DDL Separated from App DML

### PG-SEC-PRIV-010 — Migration User ≠ App User: Migration Role Gets DDL, App Role Gets Only DML on Needed Objects
Severity: **High**

Flyway runs migrations with provided DB credentials; these must have the necessary rights. A PostgreSQL superuser **bypasses all permission checks** and is described as dangerous and "not careless."

**Vulnerable (concept/SQL):**
```sql
-- Same user for app + migrations, typically over-privileged
```

**Fixed (concept/SQL):**
```sql
-- Separate roles
CREATE ROLE app_owner NOLOGIN;
CREATE ROLE app_migrator LOGIN PASSWORD '...';  -- DDL, but no SUPERUSER
CREATE ROLE app_runtime  LOGIN PASSWORD '...';  -- DML-only

-- Ownership clear: owner owns schema/objects
CREATE SCHEMA app AUTHORIZATION app_owner;

-- Migrator gets DDL in app schema
GRANT USAGE, CREATE ON SCHEMA app TO app_migrator;

-- Runtime: only DML on relevant tables
GRANT USAGE ON SCHEMA app TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE app.users TO app_runtime;
```

---

### PG-SEC-PRIV-011 — Never Run Migrations as SUPERUSER
Severity: **Critical**

**Vulnerable (concept):**
```
CI/CD runs Flyway/Alembic as postgres Superuser.
```

**Fixed (concept):**
```
CI/CD uses dedicated app_migrator without SUPERUSER/CREATEROLE/CREATEDB.
Superuser only for cluster admin, not for app schema changes.
```

---

### PG-SEC-PRIV-012 — Statements That Do Not Fit Cleanly in Transactions Must Be Handled Separately
Severity: **High**

```sql
-- Bad: mixed migration (transactional + non-transactional)
ALTER TABLE app.big_table ADD COLUMN new_col text;
CREATE INDEX CONCURRENTLY idx_big_table_new_col ON app.big_table (new_col);
```

**Fixed:** Separate schema change from CONCURRENTLY index creation into different migration steps.

---

### PG-SEC-PRIV-013 — "Undo" Is Not a Safety Net
Severity: **Medium**

Flyway Undo is optional and a Flyway Teams feature. Do not rely on it instead of backups.

### Least Privilege and Schema Separation

### PG-SEC-PRIV-014 — App Runtime Role: Only SELECT/INSERT/UPDATE/DELETE on Needed Tables, Plus USAGE on App Schema; No CREATE, No TRUNCATE
Severity: **High**

**Vulnerable (SQL):**
```sql
GRANT ALL PRIVILEGES ON SCHEMA app TO app_runtime;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA app TO app_runtime;
```

**Fixed (SQL):**
```sql
GRANT USAGE ON SCHEMA app TO app_runtime;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE app.users   TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE app.orders  TO app_runtime;
-- no TRUNCATE, no CREATE/DROP
```

---

### PG-SEC-PRIV-015 — Harden `public` Schema: REVOKE CREATE from PUBLIC (Especially for Upgrades/Existing DBs)
Severity: **High**

Since PostgreSQL 15, `PUBLIC` cannot CREATE in the `public` schema by default. For existing DBs, explicitly revoke it.

**Vulnerable (SQL):**
```sql
-- Old defaults/legacy DB: PUBLIC can create objects in public schema
```

**Fixed (SQL):**
```sql
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE yourdb FROM PUBLIC;  -- optional, if you want strict CONNECT/TEMP control
```

---

### PG-SEC-PRIV-016 — Set Default Privileges for Future Objects (Not Retroactive)
Severity: **Medium**

**Vulnerable (SQL):**
```sql
-- Runtime gets DML on today's tables,
-- but new tables after migration are suddenly unauthorized (or vice versa, too open).
```

**Fixed (SQL):**
```sql
ALTER DEFAULT PRIVILEGES IN SCHEMA app
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_runtime;

ALTER DEFAULT PRIVILEGES IN SCHEMA app
  GRANT USAGE, SELECT ON SEQUENCES TO app_runtime;
```

---

### PG-SEC-PRIV-017 — No Dangerous Role Attributes for App Users: No SUPERUSER, No CREATEDB, No CREATEROLE, No BYPASSRLS
Severity: **Critical**

**Vulnerable (SQL):**
```sql
ALTER ROLE app_runtime SUPERUSER;
-- or:
ALTER ROLE app_runtime BYPASSRLS;
```

**Fixed (SQL):**
```sql
ALTER ROLE app_runtime NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
```

## Rules: Connection Strings/Secrets and Audit Logging

### PG-SEC-PRIV-018 — No DB Passwords in `PGPASSWORD` (or Generally Env Vars Where Avoidable); Prefer .pgpass/Passfile or Secret Manager
Severity: **High**

**Vulnerable (Configuration):**
```bash
export PGPASSWORD='SuperSecret'
python app.py
```

**Fixed (Configuration):**
```bash
chmod 0600 ~/.pgpass
# Content: hostname:port:database:username:password
```

---

### PG-SEC-PRIV-019 — .pgpass Must Be Correctly Protected, Otherwise It Is Ignored
Severity: **Medium**

**Vulnerable:**
```bash
chmod 0644 ~/.pgpass  # ignored
```

**Fixed:**
```bash
chmod 0600 ~/.pgpass
```

---

### PG-SEC-PRIV-020 — Do Not Log DSNs/URIs (Can Contain user:password@...)
Severity: **High**

**Vulnerable (asyncpg/Python):**
```python
dsn = os.environ["DATABASE_URL"]
logger.info("Connecting to DB: %s", dsn)  # leak
conn = await asyncpg.connect(dsn)
```

**Fixed (asyncpg/Python):**
```python
dsn = os.environ["DATABASE_URL"]
logger.info("Connecting to DB (redacted): postgres://%s@%s/%s", user, host, dbname)
conn = await asyncpg.connect(dsn)  # don't log DSN itself
```

---

### PG-SEC-PRIV-021 — Do Not Abuse `application_name` as a Container for DSN/Secrets
Severity: **Medium**

`application_name` appears in `pg_stat_activity` and logs — keep it non-sensitive.

**Vulnerable (Python):**
```python
conn = psycopg2.connect(dsn, application_name=f"api dsn={dsn}")
```

**Fixed (Python):**
```python
conn = psycopg2.connect(dsn, application_name="api-service/v3")
```

### Audit Logging

### PG-SEC-PRIV-022 — `log_statement` Not Blindly Set to 'all'; At Least Scope to 'ddl' or 'mod'
Severity: **Medium**

**Vulnerable (postgresql.conf):**
```conf
log_statement = 'all'
```

**Fixed (postgresql.conf):**
```conf
log_statement = 'ddl'   # or 'mod' if DML audit is really needed
```

---

### PG-SEC-PRIV-023 — If `log_statement` Is Active: Configure Bind Parameter Logging Deliberately
Severity: **High**

**Vulnerable (postgresql.conf):**
```conf
log_statement = 'mod'
log_parameter_max_length = -1
```

**Fixed (postgresql.conf):**
```conf
log_statement = 'mod'
log_parameter_max_length = 0
log_parameter_max_length_on_error = 0
```

---

### PG-SEC-PRIV-024 — Log Files Not World-Readable; Logs Can Contain Sensitive Data
Severity: **Medium**

**Vulnerable (Configuration):**
```conf
log_file_mode = 0644
```

**Fixed (Configuration):**
```conf
log_file_mode = 0600
```

## Rules: pgcrypto, Password Storage, and Row-Level Security

### PG-SEC-PRIV-025 — Never Store Passwords in Plaintext; Use crypt(password, gen_salt('bf', ...)) and Verify with crypt(entered, stored_hash)=stored_hash
Severity: **Critical**

**Vulnerable (SQL):**
```sql
INSERT INTO app.users(email, password) VALUES ($1, $2);
```

**Fixed (SQL, DB-side):**
```sql
INSERT INTO app.users(email, password_hash)
VALUES ($1, crypt($2, gen_salt('bf', 12)));
```

**Fixed (SQL, Verify):**
```sql
SELECT (password_hash = crypt($1, password_hash)) AS ok
FROM app.users
WHERE email = $2;
```

---

### PG-SEC-PRIV-026 — No `gen_salt('md5')` for Password Storage; Prefer 'bf' (bcrypt) or Strong SHA-crypt Variants with Adequate Iteration
Severity: **High**

---

### PG-SEC-PRIV-027 — If DB-side Hashing: Only Over Parameterized Queries (Password in Query Text/Logs Otherwise)
Severity: **Medium**

**Vulnerable (psycopg2):**
```python
cur.execute(f"SELECT crypt('{pw}', password_hash) = password_hash FROM app.users WHERE email='{email}';")
```

**Fixed (psycopg2):**
```python
cur.execute(
    "SELECT (password_hash = crypt(%s, password_hash)) AS ok "
    "FROM app.users WHERE email=%s;",
    (pw, email),
)
ok = cur.fetchone()[0]
```

### Row-Level Security (RLS): Multi-Tenant Isolation

### PG-SEC-PRIV-028 — Multi-Tenant Tables: Enable RLS + Define Policies for SELECT and DML (USING + WITH CHECK)
Severity: **Critical**

**Vulnerable (SQL):**
```sql
-- No RLS: app bug or SQLi can read across tenants
SELECT * FROM app.orders WHERE tenant_id = $1;
```

**Fixed (SQL, Basic pattern):**
```sql
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY orders_tenant_isolation
ON app.orders
FOR ALL
USING (tenant_id = current_setting('app.tenant_id')::uuid)
WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
```

---

### PG-SEC-PRIV-029 — Enable FORCE ROW LEVEL SECURITY So the Table Owner Also Cannot Bypass Policies
Severity: **High**

**Vulnerable (SQL):**
```sql
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;
```

**Fixed (SQL):**
```sql
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.orders FORCE ROW LEVEL SECURITY;
```

---

### PG-SEC-PRIV-030 — No Roles with BYPASSRLS for App or Migration; That Is a Hard Bypass
Severity: **Critical**

**Vulnerable (SQL):**
```sql
ALTER ROLE app_runtime BYPASSRLS;
```

**Fixed (SQL):**
```sql
ALTER ROLE app_runtime NOBYPASSRLS;
ALTER ROLE app_migrator NOBYPASSRLS;
```

---

### PG-SEC-PRIV-031 — Set Tenant Context Per Request via `SET LOCAL` (Affects Only Until Transaction End)
Severity: **High**

**Vulnerable (asyncpg):**
```python
await conn.execute("SET app.tenant_id = $1", tenant_id)
rows = await conn.fetch("SELECT * FROM app.orders;")
```

**Fixed (asyncpg):**
```python
async with conn.transaction():
    await conn.execute("SET LOCAL app.tenant_id = $1", tenant_id)
    rows = await conn.fetch("SELECT * FROM app.orders;")
```

## Rules: Connection Pooling Security and Error Exposure

### PG-SEC-PRIV-032 — PgBouncer Session Pooling: Reset Session State on Client Release (server_reset_query=DISCARD ALL)
Severity: **High**

**Vulnerable (pgbouncer.ini):**
```ini
server_reset_query =
pool_mode = session
```

**Fixed (pgbouncer.ini):**
```ini
pool_mode = session
server_reset_query = DISCARD ALL
```

---

### PG-SEC-PRIV-033 — PgBouncer Transaction Pooling: Do Not Rely on Session Features; Context Only Within a Transaction via SET LOCAL
Severity: **High**

**Vulnerable (Concept):**
```
pool_mode=transaction, but app uses SET (session-level), TEMP TABLES, LISTEN/NOTIFY listeners, etc.
```

**Fixed (Concept / asyncpg):**
```python
async with conn.transaction():
    await conn.execute("SET LOCAL app.tenant_id = $1", tenant_id)
    # further queries...
```

---

### PG-SEC-PRIV-034 — asyncpg Pool: Do Not Disable Connection Reset; Custom reset Must Actually Clean Session State
Severity: **High**

**Vulnerable (asyncpg):**
```python
pool = await asyncpg.create_pool(dsn, reset=lambda c: None)
```

**Fixed (asyncpg):**
```python
pool = await asyncpg.create_pool(dsn)  # default reset is fine
```

---

### PG-SEC-PRIV-035 — If Using SET ROLE: Always RESET ROLE (or SET LOCAL ROLE) Per Request/Transaction, Otherwise Role Leaks
Severity: **High**

**Vulnerable (SQL/Python):**
```python
cur.execute("SET ROLE app_readonly;")
cur.execute("SELECT ...;")
# connection returned to pool without RESET ROLE
```

**Fixed (SQL/Python):**
```python
cur.execute("BEGIN;")
cur.execute("SET LOCAL ROLE app_readonly;")
cur.execute("SELECT ...;")
cur.execute("COMMIT;")
# LOCAL ends automatically; alternatively: cur.execute("RESET ROLE;")
```

### Error Message Exposure

### PG-SEC-PRIV-036 — No psycopg2 Error Details (pgerror, Query Snippets) Returned to API Clients; Log Internally, Map Externally (SQLSTATE)
Severity: **High**

**Vulnerable (FastAPI/psycopg2):**
```python
try:
    cur.execute("SELECT * FROM app.users WHERE id = %s", (user_id,))
except psycopg2.Error as e:
    raise HTTPException(status_code=400, detail=str(e.pgerror))
```

**Fixed (FastAPI/psycopg2):**
```python
try:
    cur.execute("SELECT * FROM app.users WHERE id = %s", (user_id,))
except psycopg2.Error as e:
    logger.exception("db error", extra={"sqlstate": e.pgcode})
    raise HTTPException(status_code=500, detail="Database error")
```

---

### PG-SEC-PRIV-037 — For asyncpg: Do Not Reflect detail/hint From Exceptions Unfiltered Into Responses; Map Based on SQLSTATE
Severity: **High**

**Vulnerable (asyncpg):**
```python
try:
    await conn.execute("INSERT INTO app.users(email) VALUES($1)", email)
except Exception as e:
    raise HTTPException(status_code=400, detail=str(e))
```

**Fixed (asyncpg):**
```python
try:
    await conn.execute("INSERT INTO app.users(email) VALUES($1)", email)
except asyncpg.PostgresError as e:
    logger.exception("db error", extra={"sqlstate": getattr(e, "sqlstate", None)})
    raise HTTPException(status_code=400, detail="Invalid input")
```

## Summary Table

| Rule ID | Area | Severity | Short Description |
|---|---|---|---|
| PG-SEC-INJ-001 | SQLi | Critical | psycopg2: no string interpolation; %s + params |
| PG-SEC-INJ-002 | SQLi | Critical | asyncpg: no string interpolation; $1 + args |
| PG-SEC-INJ-003 | SQLi | High | Never quote placeholders (`'%s'`) |
| PG-SEC-INJ-004 | SQLi | High | LIKE: wildcards in parameter, not query string |
| PG-SEC-INJ-005 | SQLi | Medium | LIKE: backslashes correct via `ESCAPE ''` |
| PG-SEC-INJ-006 | SQLi | High | IN lists not joined; use Tuple/ANY |
| PG-SEC-INJ-007 | Identifier | Critical | Identifiers not parameterizable; use psycopg2.sql.Identifier |
| PG-SEC-INJ-008 | Identifier | Critical | Dynamic columns/tables only via allowlist + Identifier |
| PG-SEC-INJ-009 | Identifier | High | Qualified names built structurally, not string-concatenated |
| PG-SEC-PRIV-010 | Migration | High | Migration user (DDL) separate from app user (DML) |
| PG-SEC-PRIV-011 | Migration | Critical | No migrations as SUPERUSER |
| PG-SEC-PRIV-012 | Migration | High | Non-transactional statements handled separately |
| PG-SEC-PRIV-013 | Migration | Medium | Undo not a safety net |
| PG-SEC-PRIV-014 | Privileges | High | Runtime only USAGE+targeted DML; no CREATE/TRUNCATE |
| PG-SEC-PRIV-015 | Privileges | High | `public` schema: REVOKE CREATE from PUBLIC |
| PG-SEC-PRIV-016 | Privileges | Medium | Default privileges for future objects |
| PG-SEC-PRIV-017 | Privileges | Critical | No dangerous role attributes: SUPERUSER/CREATEDB/CREATEROLE/BYPASSRLS |
| PG-SEC-PRIV-018 | Secrets | High | No PGPASSWORD; prefer .pgpass/passfile |
| PG-SEC-PRIV-019 | Secrets | Medium | .pgpass permissions correct (0600) |
| PG-SEC-PRIV-020 | Secrets | High | DSN/URI not logged (can contain user:password@) |
| PG-SEC-PRIV-021 | Secrets | Medium | `application_name` not abused for DSN/secrets |
| PG-SEC-PRIV-022 | Audit | Medium | `log_statement` not 'all'; scope it |
| PG-SEC-PRIV-023 | Audit | High | Bind parameter logging deliberate with `log_statement` |
| PG-SEC-PRIV-024 | Audit | Medium | Logs not world-readable |
| PG-SEC-PRIV-025 | Crypto | Critical | Passwords: `crypt()` + `gen_salt('bf')` |
| PG-SEC-PRIV-026 | Crypto | High | No `md5`-crypt; prefer `bf`/strong SHA-crypt |
| PG-SEC-PRIV-027 | Crypto | Medium | DB-side hashing only with parameter binding; no passwords in query text |
| PG-SEC-PRIV-028 | RLS | Critical | RLS + Policies (USING/WITH CHECK) for tenant isolation |
| PG-SEC-PRIV-029 | RLS | High | `FORCE ROW LEVEL SECURITY` enabled |
| PG-SEC-PRIV-030 | RLS | Critical | No BYPASSRLS for app/migration |
| PG-SEC-PRIV-031 | RLS | High | Tenant context via `SET LOCAL` per transaction |
| PG-SEC-PRIV-032 | Pooling | High | PgBouncer session pooling: reset (DISCARD ALL) |
| PG-SEC-PRIV-033 | Pooling | High | PgBouncer transaction pooling: no session features; SET LOCAL |
| PG-SEC-PRIV-034 | Pooling | High | asyncpg pool reset not disabled; state cleanly reset |
| PG-SEC-PRIV-035 | Pooling | High | `SET ROLE` in pools always reset (RESET/LOCAL) |
| PG-SEC-PRIV-036 | Errors | High | psycopg2: no pgerror details to clients; map SQLSTATE |
| PG-SEC-PRIV-037 | Errors | High | asyncpg: no exception details reflected; map SQLSTATE |

## Sources

- psycopg2 documentation (SQL injection prevention,psycopg2.sql): https://www.psycopg.org/docs/
- psycopg2.sql module for safe identifier composition: https://www.psycopg.org/docs/sql.html
- asyncpg documentation (parameterized queries, connection): https://magicstack.github.io/asyncpg/current/
- PostgreSQL privileges and roles: https://www.postgresql.org/docs/current/user-manag.html
- PostgreSQL row-level security: https://www.postgresql.org/docs/current/ddl-rowsecurity.html
- PostgreSQL log_statement and parameter logging: https://www.postgresql.org/docs/current/runtime-config-logging.html
- PostgreSQL pgcrypto for password hashing: https://www.postgresql.org/docs/current/pgcrypto.html
- PgBouncer pool modes and reset queries: https://www.pgbouncer.org/configuration.html
- OWASP SQL Injection: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html

## Rule Checklist — Did you check all of these?

Before finalizing the report, verify each rule was considered:

| Rule-ID | Topic | Checked? |
|---|---|---|
| PG-SEC-INJ-001 | psycopg2: no string interpolation | ☐ |
| PG-SEC-INJ-002 | asyncpg: no string interpolation | ☐ |
| PG-SEC-INJ-003 | Never quote placeholders | ☐ |
| PG-SEC-INJ-004 | LIKE wildcards in parameter | ☐ |
| PG-SEC-INJ-005 | LIKE with backslashes: explicit ESCAPE | ☐ |
| PG-SEC-INJ-006 | No dynamic IN lists via join | ☐ |
| PG-SEC-INJ-007 | Identifiers via sql.Identifier | ☐ |
| PG-SEC-INJ-008 | Dynamic columns/tables via allowlist | ☐ |
| PG-SEC-INJ-009 | Qualified names built structurally | ☐ |
| PG-SEC-PRIV-010 | Migration user separate from app user | ☐ |
| PG-SEC-PRIV-011 | Never migrate as SUPERUSER | ☐ |
| PG-SEC-PRIV-012 | Non-transactional statements separate | ☐ |
| PG-SEC-PRIV-013 | Undo not a safety net | ☐ |
| PG-SEC-PRIV-014 | Runtime only targeted DML | ☐ |
| PG-SEC-PRIV-015 | Harden public schema | ☐ |
| PG-SEC-PRIV-016 | Default privileges for future objects | ☐ |
| PG-SEC-PRIV-017 | No dangerous role attributes | ☐ |
| PG-SEC-PRIV-018 | No PGPASSWORD; prefer .pgpass | ☐ |
| PG-SEC-PRIV-019 | .pgpass must be 0600 | ☐ |
| PG-SEC-PRIV-020 | Do not log DSN/URI | ☐ |
| PG-SEC-PRIV-021 | No secrets in application_name | ☐ |
| PG-SEC-PRIV-022 | log_statement not blindly 'all' | ☐ |
| PG-SEC-PRIV-023 | Bind parameter logging deliberate | ☐ |
| PG-SEC-PRIV-024 | Logs not world-readable | ☐ |
| PG-SEC-PRIV-025 | Passwords: crypt() + gen_salt('bf') | ☐ |
| PG-SEC-PRIV-026 | No md5-crypt; prefer bf | ☐ |
| PG-SEC-PRIV-027 | DB-side hashing with parameter binding | ☐ |
| PG-SEC-PRIV-028 | RLS + Policies for tenant isolation | ☐ |
| PG-SEC-PRIV-029 | FORCE ROW LEVEL SECURITY enabled | ☐ |
| PG-SEC-PRIV-030 | No BYPASSRLS for app/migration | ☐ |
| PG-SEC-PRIV-031 | Tenant context via SET LOCAL | ☐ |
| PG-SEC-PRIV-032 | PgBouncer session: DISCARD ALL | ☐ |
| PG-SEC-PRIV-033 | PgBouncer transaction: SET LOCAL | ☐ |
| PG-SEC-PRIV-034 | asyncpg pool reset not disabled | ☐ |
| PG-SEC-PRIV-035 | SET ROLE always reset | ☐ |
| PG-SEC-PRIV-036 | psycopg2: no pgerror to clients | ☐ |
| PG-SEC-PRIV-037 | asyncpg: no exception details reflected | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
