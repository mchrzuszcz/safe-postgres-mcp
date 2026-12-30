# safe-postgres-mcp

[![CI](https://github.com/mchrzuszcz/safe-postgres-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/mchrzuszcz/safe-postgres-mcp/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40machrzuszcz%2Fsafe-postgres-mcp)](https://www.npmjs.com/package/@machrzuszcz/safe-postgres-mcp)
[![Glama MCP Server](https://glama.ai/mcp/servers/mchrzuszcz/safe-postgres-mcp/badges/score.svg)](https://glama.ai/mcp/servers/mchrzuszcz/safe-postgres-mcp)

Read-only PostgreSQL and Supabase MCP server that blocks mutations, enforces Row Level Security (RLS), caps rows, and stops runaway queries.

![safe-postgres-mcp 4-layer read-only defense workflow](docs/workflow.svg)

## What Problem This Solves

You want Claude Code, Cursor, or Codex to inspect your database schema, run read-only checks, and explain slow queries. Giving an agent a raw SQL tool is risky: a hallucination or a prompt injection hidden inside user-generated table text can try to delete rows, read system tables, dump millions of records, or leak another tenant's data.

`safe-postgres-mcp` puts four independent safety checks between the agent and PostgreSQL so a single mistake or bypassed regex cannot damage the database.

## What Could Go Wrong vs How It Stops It

| Real-world risk | Example agent query | How `safe-postgres-mcp` stops it |
| --- | --- | --- |
| Hidden writes or DDL | `SELECT 1; DROP TABLE documents;` or `WITH d AS (DELETE FROM documents RETURNING *) SELECT * FROM d` | AST parser rejects stacked queries, DDL/DML, mutating CTEs, and `FOR UPDATE` clauses before anything reaches Postgres. |
| Reading system catalogs or files | `SELECT * FROM pg_roles`, `SELECT * FROM auth.users`, `SELECT pg_read_file('/etc/passwd')` | Schema allowlist blocks non-allowed schemas and unqualified `pg_*` relations; dangerous built-in functions are denied. |
| Runaway queries or loops | `SELECT * FROM huge_table` with no `LIMIT`, or 1000 calls in a loop | Wraps every `SELECT` in an enforced row limit, runs inside a `statement_timeout`, reserves quota via an atomic SQL RPC, and trips a kill switch after repeated violations. |
| Cross-tenant leakage or leaked secrets | Querying a multi-tenant table as a superuser, or triggering a DB connection error | Executes inside `BEGIN TRANSACTION READ ONLY` with `SET LOCAL ROLE mcp_reader` (so `FORCE RLS` applies), always rolls back, and strips passwords/tokens from error messages. |

## Why Not Just Use X?

| Option | Tradeoff vs `safe-postgres-mcp` |
| --- | --- |
| Archived `@modelcontextprotocol/server-postgres` | Unmaintained and offers no SQL AST guard, no `SET LOCAL ROLE` / `FORCE RLS` enforcement, no automatic row cap, no quota or kill switch, and no error secret redaction. |
| Official Supabase MCP | Built for broader project management, including DDL and write operations. `safe-postgres-mcp` is a dedicated read-only query sandbox with AST blocking, row caps, an atomic quota RPC, and a kill switch. |
| A plain `READ ONLY` PostgreSQL user alone | Still allows `pg_*` system catalog reads, unbounded `SELECT *` scans, and `EXPLAIN ANALYZE`. It also provides no per-actor rate limit or kill switch, and raw driver errors can leak connection strings or secrets. |

## What You Can Use It For

- **Safe database access for coding agents:** Connect Claude Code, Cursor, or Codex to PostgreSQL or Supabase to inspect tables, verify data, and debug features without write privileges.
- **Read-only query plan diagnosis:** Run `explain_query` to inspect `EXPLAIN (FORMAT JSON)` plans without ever executing `EXPLAIN ANALYZE` (which actually runs the query).
- **Offline SQL validation in CI:** Use `safe-postgres-mcp check-sql` to validate agent-generated SQL strings in scripts or pipelines before execution.

## Example Input & Output

![safe-postgres-mcp CLI SQL AST guard demo](docs/demo.gif)

Offline SQL check:

```bash
$ npx -y @machrzuszcz/safe-postgres-mcp check-sql "SELECT id, title FROM public.documents"
{
  "allowed": true,
  "normalizedSql": "SELECT id, title FROM public.documents",
  "wrappedLimitSql": "SELECT * FROM (SELECT id, title FROM public.documents) AS _pg_guard_subq LIMIT 101",
  "explainSql": "EXPLAIN (FORMAT JSON) SELECT id, title FROM public.documents",
  "effectiveMaxRows": 100,
  "referencedTables": ["public.documents"]
}

$ npx -y @machrzuszcz/safe-postgres-mcp check-sql "SELECT * FROM pg_roles"
{
  "allowed": false,
  "error": "Access to system catalog relation 'pg_roles' is forbidden by policy."
}
```

## How the 4 Defense Layers Work

1. **AST SQL guard (`src/guard/sql-guard.ts`):** Parses SQL with `pgsql-ast-parser` instead of brittle regexes, accepts only a single read-only query, blocks `pg_*` system relations, disallowed schemas, locking clauses, and dangerous functions, and wraps results with a hard row limit.
2. **Database-enforced read-only transaction (`src/db/pg-executor.ts`):** Wraps every query in `BEGIN TRANSACTION READ ONLY`, sets `SET LOCAL statement_timeout`, restricts `search_path`, optionally switches to a non-privileged role (`SET LOCAL ROLE`) with `app.tenant_id` for RLS, and unconditionally runs `ROLLBACK` in `finally`.
3. **Atomic quota & kill switch (`src/guard/policy.ts` + SQL RPC):** Tracks per-actor usage using `public.atomic_quota_reserve()` (`INSERT ... ON CONFLICT DO UPDATE WHERE call_count < p_max_calls`) so concurrent server instances cannot race past the limit. Repeated policy violations trip a kill switch that requires a non-empty operator note to reset.
4. **Secret redaction & untrusted data framing (`src/guard/redactor.ts`):** Redacts connection strings, passwords, bearer tokens, `sbp_` tokens, `sk-` keys, and JWTs from errors, maps common Postgres error codes safely, and marks returned rows as untrusted data.

## MCP Tools

All 5 tools are annotated with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`.

| Tool | Purpose | Key Inputs |
| --- | --- | --- |
| `list_schemas` | Lists PostgreSQL schemas permitted by server policy. | none |
| `list_tables` | Lists tables and views in an allowed schema with RLS status. | `schema?` |
| `describe_table` | Returns columns, types, nullability, defaults, primary keys, and RLS status. | `table`, `schema?` |
| `query_readonly` | Executes a validated single `SELECT` inside a read-only transaction with row caps and timeout. | `sql`, `maxRows?` |
| `explain_query` | Returns `EXPLAIN (FORMAT JSON)` plan for a validated `SELECT` (never `ANALYZE`). | `sql` |

## Database Migrations (Supabase / PostgreSQL)

[20260101000000_mcp_guard_schema.sql](supabase/migrations/20260101000000_mcp_guard_schema.sql) provisions:

- `public.mcp_quota_usage` and `public.mcp_audit_logs` with RLS
- `public.atomic_quota_reserve(...)` (`SECURITY DEFINER SET search_path = public, pg_temp`, executable by `mcp_reader` without direct table write grants)
- `public.documents` sample multi-tenant table with `FORCE ROW LEVEL SECURITY`
- `mcp_reader` non-privileged role for verifying RLS enforcement

```bash
DATABASE_URL="postgresql://postgres:password@localhost:5432/postgres" npm run migrate
```

## Setup & MCP Client Configuration

Pure TypeScript/JavaScript dependencies (no native `node-gyp` build required). Run directly via `npx` with no local clone needed.

### Claude Code / Cursor (`.mcp.json`)

```json
{
  "mcpServers": {
    "safe-postgres-mcp": {
      "command": "npx",
      "args": [
        "-y",
        "@machrzuszcz/safe-postgres-mcp",
        "mcp",
        "--schemas",
        "public",
        "--max-rows",
        "100",
        "--timeout-ms",
        "5000",
        "--role",
        "mcp_reader",
        "--pg-quota-rpc"
      ],
      "env": {
        "DATABASE_URL": "${DATABASE_URL}"
      }
    }
  }
}
```

### Codex (`config.toml`)

```toml
[mcp_servers.safe_postgres]
command = "npx"
args = ["-y", "@machrzuszcz/safe-postgres-mcp", "mcp", "--schemas", "public", "--max-rows", "100", "--timeout-ms", "5000"]

[mcp_servers.safe_postgres.env]
DATABASE_URL = "${DATABASE_URL}"
```

### From Source

```bash
npm install
npm run build
```

## Testing & CI

- Local integration tests and the spawned `stdio` MCP test run against real PostgreSQL compiled to WASM via `@electric-sql/pglite`, verifying `FORCE ROW LEVEL SECURITY` tenant isolation with `SET LOCAL ROLE mcp_reader`, `atomic_quota_reserve`, and PostgreSQL `25006` read-only write rejections.
- GitHub Actions runs a Node 20/22 verification matrix (`typecheck`, `lint`, `build`, `test:coverage`) plus a live `postgres:16-alpine` service job running `tests/integration/postgres.live.test.ts`.

```bash
npm run typecheck
npm run lint
npm run build
npm run test:coverage
```

## Related Projects

- [agent-guardrails-harness](https://github.com/mchrzuszcz/agent-guardrails-harness): Deterministic tool-execution firewall, kill switch, and baseline regression eval harness for AI agents (Python 3.12+).
- [codegraph-mcp](https://github.com/mchrzuszcz/codegraph-mcp): Read-only MCP server for deterministic TypeScript/JavaScript dependency graphs, blast radius, and git co-change coupling.

## Glama MCP Server Listing

Browse tool definitions, check quality and maintenance scores, or test the server online via [Glama](https://glama.ai/mcp/servers/mchrzuszcz/safe-postgres-mcp).

## License

MIT
