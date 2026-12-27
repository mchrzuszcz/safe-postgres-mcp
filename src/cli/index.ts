import { program } from "commander";
import { formatSafeError } from "../guard/redactor.js";
import { validateReadOnlySql } from "../guard/sql-guard.js";
import { startSafePostgresStdioServer } from "../mcp/server.js";

function parseSchemas(raw?: string): string[] {
  if (!raw) return ["public"];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

program
  .name("safe-postgres-mcp")
  .version("0.1.0")
  .description(
    "Hardened read-only PostgreSQL / Supabase MCP server with AST SQL validation and RLS support.",
  );

program
  .command("mcp")
  .description("Start the read-only PostgreSQL MCP server over stdio transport.")
  .option(
    "--database-url <url>",
    "PostgreSQL connection string (falls back to DATABASE_URL env var).",
  )
  .option("--schemas <csv>", "Comma-separated allowed schema names.", "public")
  .option("--max-rows <n>", "Default row limit for query_readonly.", "100")
  .option("--timeout-ms <ms>", "Statement timeout in milliseconds.", "5000")
  .option("--max-queries <n>", "Per-actor hourly tool call limit.", "120")
  .option("--pg-quota-rpc", "Use public.atomic_quota_reserve RPC for quota tracking.")
  .option("--actor-id <id>", "Actor identifier for quota tracking.", "default-agent")
  .option("--tenant-id <id>", "Optional app.tenant_id RLS session value.")
  .option("--role <name>", "Optional non-privileged PostgreSQL role enforced via SET LOCAL ROLE.")
  .action(
    async (options: {
      databaseUrl?: string;
      schemas: string;
      maxRows: string;
      timeoutMs: string;
      maxQueries: string;
      pgQuotaRpc?: boolean;
      actorId: string;
      tenantId?: string;
      role?: string;
    }) => {
      const databaseUrl = options.databaseUrl ?? process.env.DATABASE_URL;
      if (!databaseUrl) {
        console.error("Error: provide --database-url or set DATABASE_URL.");
        process.exit(1);
      }
      try {
        await startSafePostgresStdioServer({
          databaseUrl,
          allowedSchemas: parseSchemas(options.schemas),
          maxRows: Number.parseInt(options.maxRows, 10),
          statementTimeoutMs: Number.parseInt(options.timeoutMs, 10),
          maxQueriesPerHour: Number.parseInt(options.maxQueries, 10),
          usePgQuotaRpc: Boolean(options.pgQuotaRpc),
          actorId: options.actorId,
          tenantId: options.tenantId,
          role: options.role,
        });
      } catch (err) {
        console.error("Error:", formatSafeError(err, [databaseUrl]));
        process.exit(1);
      }
    },
  );

program
  .command("check-sql")
  .description("Validate a SQL string offline against the AST read-only guard.")
  .argument("<sql>", "SQL string to validate.")
  .option("--schemas <csv>", "Comma-separated allowed schema names.", "public")
  .option("--max-rows <n>", "Row limit for the wrapped query.", "100")
  .action(
    (
      sql: string,
      options: {
        schemas: string;
        maxRows: string;
      },
    ) => {
      try {
        const result = validateReadOnlySql(sql, {
          allowedSchemas: parseSchemas(options.schemas),
          maxRows: Number.parseInt(options.maxRows, 10),
        });
        process.stdout.write(
          JSON.stringify({ allowed: true, ...result }, null, 2) + "\n",
        );
      } catch (err) {
        process.stdout.write(
          JSON.stringify(
            { allowed: false, error: formatSafeError(err) },
            null,
            2,
          ) + "\n",
        );
        process.exit(1);
      }
    },
  );

program.parseAsync().catch((err: unknown) => {
  console.error("Error:", formatSafeError(err));
  process.exit(1);
});
