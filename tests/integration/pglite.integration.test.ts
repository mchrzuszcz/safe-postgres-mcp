import { describe, it, expect, afterEach } from "vitest";
import { PgRpcQuotaStore } from "../../src/guard/policy.js";
import { PgliteExecutor } from "../helpers/pglite-executor.js";

const executors: PgliteExecutor[] = [];

async function makeExecutor() {
  const exec = await PgliteExecutor.create({ seedDocuments: true });
  executors.push(exec);
  return exec;
}

afterEach(async () => {
  while (executors.length > 0) {
    const exec = executors.pop();
    if (exec) await exec.close();
  }
});

describe("PGlite migration, atomic quota RPC, and RLS integration", () => {
  it("enforces atomic_quota_reserve limits without exceeding max_calls", async () => {
    const exec = await makeExecutor();
    const store = new PgRpcQuotaStore({
      executor: exec,
      maxCalls: 3,
      windowSeconds: 3600,
    });

    const r1 = await store.reserve("agent-1", "query_readonly");
    const r2 = await store.reserve("agent-1", "query_readonly");
    const r3 = await store.reserve("agent-1", "query_readonly");
    const r4 = await store.reserve("agent-1", "query_readonly");
    const r5 = await store.reserve("agent-2", "query_readonly");

    expect(r1).toEqual({ allowed: true, used: 1, remaining: 2 });
    expect(r2).toEqual({ allowed: true, used: 2, remaining: 1 });
    expect(r3).toEqual({ allowed: true, used: 3, remaining: 0 });
    expect(r4).toEqual({ allowed: false, used: 3, remaining: 0 });
    expect(r5).toEqual({ allowed: true, used: 1, remaining: 2 });
  });

  it("isolates tenant rows strictly via FORCE ROW LEVEL SECURITY", async () => {
    const exec = await makeExecutor();

    // Non-privileged role without tenant context sees 0 rows.
    await exec.queryDirect("SET ROLE mcp_reader");
    const none = await exec.runReadOnly(
      (tx) => tx.query<{ title: string }>("SELECT title FROM public.documents ORDER BY id"),
      { statementTimeoutMs: 2000, allowedSchemas: ["public"] },
    );
    expect(none.rows).toEqual([]);

    // Tenant A sees only Tenant A rows.
    const tenantA = await exec.runReadOnly(
      (tx) => tx.query<{ title: string }>("SELECT title FROM public.documents ORDER BY id"),
      { statementTimeoutMs: 2000, allowedSchemas: ["public"], tenantId: "tenant-a" },
    );
    expect(tenantA.rows.map((r) => r.title)).toEqual([
      "Alpha Runbook",
      "Alpha Metrics",
    ]);

    // Tenant B sees only Tenant B rows.
    const tenantB = await exec.runReadOnly(
      (tx) => tx.query<{ title: string }>("SELECT title FROM public.documents ORDER BY id"),
      { statementTimeoutMs: 2000, allowedSchemas: ["public"], tenantId: "tenant-b" },
    );
    expect(tenantB.rows.map((r) => r.title)).toEqual(["Beta Secret"]);

    await exec.queryDirect("RESET ROLE");
  });

  it("rejects write statements at PostgreSQL READ ONLY transaction level", async () => {
    const exec = await makeExecutor();

    await expect(
      exec.runReadOnly(
        (tx) =>
          tx.query(
            "INSERT INTO public.documents (tenant_id, title, body) VALUES ('tenant-a', 'x', 'y')",
          ),
        { statementTimeoutMs: 2000, allowedSchemas: ["public"], tenantId: "tenant-a" },
      ),
    ).rejects.toMatchObject({ code: "25006" });
  });
});
