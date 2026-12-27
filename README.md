# pg-mcp-guard

Hardened read-only PostgreSQL and Supabase Model Context Protocol (MCP) server with AST-level SQL validation, Row Level Security (RLS) session scoping, atomic quota reservation RPC, secret redaction, and a kill switch.

## Architecture

```mermaid
flowchart LR
  Agent["AI Agent (MCP Client)"] -->|"JSON-RPC stdio"| Server["MCP Server (src/mcp/server.ts)"]
  Server --> Policy["Policy Engine + Kill Switch (src/guard/policy.ts)"]
  Policy --> Quota["atomic_quota_reserve RPC (Postgres)"]
  Server --> Guard["SQL AST Guard (pgsql-ast-parser)"]
  Guard --> Exec["PgExecutor: BEGIN READ ONLY + timeout + RLS"]
  Exec --> PG["PostgreSQL / Supabase"]
  Exec --> Redact["Secret Redactor & Error Mapper"]
  Redact --> Agent
```

## MCP Tools

Every tool is annotated with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`.

| Tool | Purpose | Key Inputs |
| --- | --- | --- |
| `list_schemas` | Lists PostgreSQL schemas permitted by server policy. | none |
| `list_tables` | Lists base tables, views, and RLS status in an allowed schema. | `schema?` |
| `describe_table` | Returns column metadata, nullability, defaults, primary key, and RLS status. | `table`, `schema?` |
| `query_readonly` | Executes a validated single `SELECT` inside `BEGIN TRANSACTION READ ONLY` with row caps and statement timeout. | `sql`, `maxRows?` |
| `explain_query` | Returns `EXPLAIN (FORMAT JSON)` for a validated `SELECT` (never `EXPLAIN ANALYZE`). | `sql` |

## Defense-in-Depth Security Model

1. **AST SQL Validation (`src/guard/sql-guard.ts`):** Uses `pgsql-ast-parser` to reject stacked statements, DDL, DML, mutating CTEs (`WITH d AS (DELETE ...) SELECT ...`), row-locking clauses (`FOR UPDATE` / `FOR SHARE`), disallowed schemas (`pg_catalog`, `auth`, `vault`, `storage`, `information_schema`), and dangerous functions (`pg_read_file`, `pg_sleep`, `dblink`, `set_config`, `current_setting`, etc.).
2. **Database-Layer Read-Only Transactions (`src/db/pg-executor.ts`):** Wraps every query in `BEGIN TRANSACTION READ ONLY`, applies `SET LOCAL statement_timeout`, restricts `search_path`, optionally scopes `app.tenant_id` for RLS, and unconditionally runs `ROLLBACK` in `finally`.
3. **Atomic Quota Enforcement (`supabase/migrations/`):** Implements `public.atomic_quota_reserve()` using `INSERT ... ON CONFLICT DO UPDATE WHERE call_count < p_max_calls`, preventing race conditions across concurrent server instances.
4. **Kill Switch (`src/guard/policy.ts`):** Automatically halts tool execution after consecutive policy violations and requires a non-empty operator note to reset.
5. **Secret Redaction & Safe Errors (`src/guard/redactor.ts`):** Strips connection strings, passwords, bearer tokens, `sbp_` tokens, `sk-` keys, and JWTs from errors and maps known PostgreSQL error codes without exposing hostnames or stack traces.
6. **Untrusted Data Framing:** Server instructions and `query_readonly` responses explicitly mark returned rows as untrusted database content, never instructions.

## Database Migrations (Supabase / PostgreSQL)

Migration [20260101000000_mcp_guard_schema.sql](supabase/migrations/20260101000000_mcp_guard_schema.sql) creates:

- `public.mcp_quota_usage` with RLS
- `public.mcp_audit_logs` with RLS
- `public.atomic_quota_reserve(...)` PL/pgSQL RPC
- `public.documents` sample multi-tenant table with `FORCE ROW LEVEL SECURITY`
- `mcp_reader` non-privileged role for verifying RLS enforcement

Apply migrations against a PostgreSQL instance:

```bash
DATABASE_URL="postgresql://postgres:password@localhost:5432/postgres" npm run migrate
```

## Setup & Usage

```bash
npm install
npm run build

# Offline SQL AST check (exit code 0 if allowed, 1 if blocked)
node dist/cli/index.js check-sql "SELECT id FROM public.documents LIMIT 10"
node dist/cli/index.js check-sql "DROP TABLE public.documents"

# Start stdio MCP server
DATABASE_URL="postgresql://..." node dist/cli/index.js mcp --schemas public --max-rows 100 --timeout-ms 5000 --role mcp_reader --pg-quota-rpc
```

## MCP Client Configuration

```json
{
  "mcpServers": {
    "pg-mcp-guard": {
      "command": "node",
      "args": [
        "/absolute/path/to/pg-mcp-guard/dist/cli/index.js",
        "mcp",
        "--schemas",
        "public",
        "--max-rows",
        "100",
        "--timeout-ms",
        "5000",
        "--pg-quota-rpc"
      ],
      "env": {
        "DATABASE_URL": "${DATABASE_URL}"
      }
    }
  }
}
```

## Testing & CI

- Local integration and `stdio` MCP tests run against real PostgreSQL compiled to WASM via `@electric-sql/pglite`.
- GitHub Actions runs both a Node 20/22 verification matrix (`typecheck`, `lint`, `build`, `test:coverage`) and a live `postgres:16-alpine` service job executing `tests/integration/postgres.live.test.ts`.

```bash
npm run typecheck
npm run lint
npm run build
npm run test:coverage
```

## License

MIT
