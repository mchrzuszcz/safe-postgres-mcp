import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { GuardPolicyEngine, PgRpcQuotaStore } from "../../src/guard/policy.js";
import { createSafePostgresMcpServer } from "../../src/mcp/server.js";
import { PgliteExecutor } from "./pglite-executor.js";

async function main() {
  const maxCalls = Number.parseInt(process.env.PG_GUARD_TEST_MAX_CALLS ?? "20", 10);
  const tenantId = process.env.PG_GUARD_TEST_TENANT_ID ?? "tenant-a";

  const executor = await PgliteExecutor.create({
    seedDocuments: true,
    knownSecrets: ["postgresql://secret-user:super-secret-pass@db.internal:5432/app"],
  });

  const policy = new GuardPolicyEngine({
    quotaStore: new PgRpcQuotaStore({
      executor,
      maxCalls,
      windowSeconds: 3600,
    }),
    allowedSchemas: ["public"],
    maxConsecutiveViolations: 3,
  });

  const server = createSafePostgresMcpServer({
    executor,
    policy,
    actorId: "stdio-test-agent",
    tenantId,
    role: "mcp_reader",
    statementTimeoutMs: 5000,
    maxRows: 10,
  });

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
