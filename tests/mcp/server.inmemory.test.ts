import { describe, it, expect, afterEach } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { GuardPolicyEngine, PgRpcQuotaStore } from "../../src/guard/policy.js";
import { createSafePostgresMcpServer } from "../../src/mcp/server.js";
import { PgliteExecutor } from "../helpers/pglite-executor.js";

const cleanups: Array<() => Promise<void>> = [];

async function setupServer(options: { maxCalls?: number; maxViolations?: number } = {}) {
  const executor = await PgliteExecutor.create({ seedDocuments: true });
  const policy = new GuardPolicyEngine({
    quotaStore: new PgRpcQuotaStore({
      executor,
      maxCalls: options.maxCalls ?? 20,
      windowSeconds: 3600,
    }),
    allowedSchemas: ["public"],
    maxConsecutiveViolations: options.maxViolations ?? 2,
  });

  const server = createSafePostgresMcpServer({
    executor,
    policy,
    actorId: "inmemory-agent",
    tenantId: "tenant-a",
    role: "mcp_reader",
    statementTimeoutMs: 3000,
    maxRows: 2,
  });

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "inmemory-test", version: "0.1.0" }, { capabilities: {} });
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

  cleanups.push(async () => {
    await client.close();
    await server.close();
    await executor.close();
  });

  return { client, policy };
}

function parseJson(result: {
  isError?: boolean;
  content: Array<{ type: string; text?: string }>;
}): Record<string, unknown> {
  expect(result.isError).not.toBe(true);
  const text = result.content.find((c) => c.type === "text")?.text ?? "{}";
  return JSON.parse(text) as Record<string, unknown>;
}

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    if (fn) await fn();
  }
});

describe("safe-postgres-mcp in-memory MCP server", () => {
  it("runs all 5 tools with RLS enforcement and handles errors and kill switch", async () => {
    const { client, policy } = await setupServer({ maxCalls: 20, maxViolations: 2 });

    const schemas = parseJson(
      (await client.callTool({ name: "list_schemas", arguments: {} })) as {
        isError?: boolean;
        content: Array<{ type: string; text?: string }>;
      },
    );
    expect(schemas.schemas).toEqual(["public"]);

    const tables = parseJson(
      (await client.callTool({ name: "list_tables", arguments: {} })) as {
        isError?: boolean;
        content: Array<{ type: string; text?: string }>;
      },
    );
    expect(Array.isArray(tables.tables)).toBe(true);

    const desc = parseJson(
      (await client.callTool({
        name: "describe_table",
        arguments: { table: "documents" },
      })) as { isError?: boolean; content: Array<{ type: string; text?: string }> },
    );
    expect(desc.rlsEnabled).toBe(true);

    const missing = (await client.callTool({
      name: "describe_table",
      arguments: { table: "nonexistent_table" },
    })) as { isError?: boolean; content: Array<{ type: string; text?: string }> };
    expect(missing.isError).toBe(true);
    expect(missing.content[0]?.text).toMatch(/not found/i);

    const query = parseJson(
      (await client.callTool({
        name: "query_readonly",
        arguments: { sql: "SELECT id, title FROM public.documents ORDER BY id" },
      })) as { isError?: boolean; content: Array<{ type: string; text?: string }> },
    );
    expect(query.rowCount).toBe(2);
    expect(JSON.stringify(query.rows)).not.toContain("Beta Secret");

    const truncatedQuery = parseJson(
      (await client.callTool({
        name: "query_readonly",
        arguments: { sql: "SELECT id FROM public.documents", maxRows: 1 },
      })) as { isError?: boolean; content: Array<{ type: string; text?: string }> },
    );
    expect(truncatedQuery.truncated).toBe(true);
    expect(truncatedQuery.rowCount).toBe(1);

    const explain = parseJson(
      (await client.callTool({
        name: "explain_query",
        arguments: { sql: "SELECT id FROM public.documents" },
      })) as { isError?: boolean; content: Array<{ type: string; text?: string }> },
    );
    expect(explain.plan).toBeTruthy();

    // Two consecutive policy violations trip the kill switch.
    const v1 = (await client.callTool({
      name: "query_readonly",
      arguments: { sql: "SELECT * FROM pg_roles" },
    })) as { isError?: boolean; content: Array<{ type: string; text?: string }> };
    expect(v1.isError).toBe(true);

    const v2 = (await client.callTool({
      name: "list_tables",
      arguments: { schema: "auth" },
    })) as { isError?: boolean; content: Array<{ type: string; text?: string }> };
    expect(v2.isError).toBe(true);
    expect(policy.killSwitch.active).toBe(true);

    const blocked = (await client.callTool({
      name: "list_schemas",
      arguments: {},
    })) as { isError?: boolean; content: Array<{ type: string; text?: string }> };
    expect(blocked.isError).toBe(true);
    expect(blocked.content[0]?.text).toMatch(/kill switch/i);
  });
});
