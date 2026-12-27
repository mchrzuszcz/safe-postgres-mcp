import { describe, it, expect } from "vitest";
import * as path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const PROJECT_ROOT = path.resolve(import.meta.dirname, "..", "..");
const TSX_BIN = path.join(PROJECT_ROOT, "node_modules", ".bin", "tsx");
const SERVER_SCRIPT = path.join(PROJECT_ROOT, "tests", "helpers", "run-pglite-mcp.ts");

function parseJson(result: {
  isError?: boolean;
  content: Array<{ type: string; text?: string }>;
}): Record<string, unknown> {
  expect(result.isError).not.toBe(true);
  const text = result.content.find((c) => c.type === "text")?.text ?? "{}";
  return JSON.parse(text) as Record<string, unknown>;
}

describe("safe-postgres-mcp stdio integration (PGlite)", () => {
  it("exposes 5 read-only tools, enforces AST/schema/function guards, and trips quota", async () => {
    const transport = new StdioClientTransport({
      command: TSX_BIN,
      args: [SERVER_SCRIPT],
      env: {
        ...Object.fromEntries(
          Object.entries(process.env).filter((entry): entry is [string, string] =>
            typeof entry[1] === "string",
          ),
        ),
        PG_GUARD_TEST_MAX_CALLS: "2",
        PG_GUARD_TEST_TENANT_ID: "tenant-a",
      },
      stderr: "pipe",
    });

    const client = new Client(
      { name: "safe-postgres-mcp-test-client", version: "0.1.0" },
      { capabilities: {} },
    );

    try {
      await client.connect(transport);

      const tools = await client.listTools();
      expect(tools.tools.map((t) => t.name).sort()).toEqual([
        "describe_table",
        "explain_query",
        "list_schemas",
        "list_tables",
        "query_readonly",
      ]);
      for (const tool of tools.tools) {
        expect(tool.annotations?.readOnlyHint).toBe(true);
        expect(tool.annotations?.destructiveHint).toBe(false);
        expect(tool.annotations?.idempotentHint).toBe(true);
        expect(tool.annotations?.openWorldHint).toBe(false);
      }

      // list_schemas
      const schemas = parseJson(
        (await client.callTool({ name: "list_schemas", arguments: {} })) as {
          isError?: boolean;
          content: Array<{ type: string; text?: string }>;
        },
      );
      expect(schemas.schemas).toEqual(["public"]);

      // list_tables
      const tables = parseJson(
        (await client.callTool({
          name: "list_tables",
          arguments: { schema: "public" },
        })) as { isError?: boolean; content: Array<{ type: string; text?: string }> },
      );
      const tableList = tables.tables as Array<{ name: string; rlsEnabled: boolean }>;
      expect(tableList.some((t) => t.name === "documents" && t.rlsEnabled)).toBe(true);

      // describe_table
      const desc = parseJson(
        (await client.callTool({
          name: "describe_table",
          arguments: { schema: "public", table: "documents" },
        })) as { isError?: boolean; content: Array<{ type: string; text?: string }> },
      );
      expect(desc.rlsEnabled).toBe(true);
      expect(desc.primaryKey).toEqual(["id"]);

      // explain_query
      const plan = parseJson(
        (await client.callTool({
          name: "explain_query",
          arguments: { sql: "SELECT id, title FROM public.documents" },
        })) as { isError?: boolean; content: Array<{ type: string; text?: string }> },
      );
      expect(plan.plan).toBeTruthy();

      // query_readonly #1 (allowed, strictly tenant-scoped via SET LOCAL ROLE mcp_reader + FORCE RLS)
      const q1 = parseJson(
        (await client.callTool({
          name: "query_readonly",
          arguments: { sql: "SELECT id, title FROM public.documents ORDER BY id" },
        })) as { isError?: boolean; content: Array<{ type: string; text?: string }> },
      );
      expect(q1.notice).toContain("untrusted");
      expect(q1.rowCount).toBe(2);
      const titles = (q1.rows as Array<{ title: string }>).map((r) => r.title);
      expect(titles).toEqual(["Alpha Runbook", "Alpha Metrics"]);
      expect(JSON.stringify(q1.rows)).not.toContain("Beta Secret");

      // query_readonly #2 (blocked mutation, consumes quota #2)
      const blocked = (await client.callTool({
        name: "query_readonly",
        arguments: { sql: "DELETE FROM public.documents WHERE id = 1" },
      })) as { isError?: boolean; content: Array<{ type: string; text?: string }> };
      expect(blocked.isError).toBe(true);
      expect(blocked.content[0]?.text).toMatch(/read-only/i);

      // query_readonly #3 (quota exceeded!)
      const quotaErr = (await client.callTool({
        name: "query_readonly",
        arguments: { sql: "SELECT id FROM public.documents" },
      })) as { isError?: boolean; content: Array<{ type: string; text?: string }> };
      expect(quotaErr.isError).toBe(true);
      expect(quotaErr.content[0]?.text).toMatch(/quota exceeded/i);

      // list_tables on disallowed schema (different tool quota bucket)
      const schemaErr = (await client.callTool({
        name: "list_tables",
        arguments: { schema: "pg_catalog" },
      })) as { isError?: boolean; content: Array<{ type: string; text?: string }> };
      expect(schemaErr.isError).toBe(true);
      expect(schemaErr.content[0]?.text).toMatch(/forbidden/i);
    } finally {
      await client.close();
    }
  });
});
