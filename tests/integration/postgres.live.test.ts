import { describe, it, expect, afterAll } from "vitest";
import { PgExecutor } from "../../src/db/pg-executor.js";
import { PgRpcQuotaStore } from "../../src/guard/policy.js";

const DATABASE_URL = process.env.DATABASE_URL;

describe.skipIf(!DATABASE_URL)("live PostgreSQL integration", () => {
  const executor = DATABASE_URL
    ? new PgExecutor({ connectionString: DATABASE_URL })
    : undefined;

  afterAll(async () => {
    if (executor) {
      await executor.close();
    }
  });

  it("enforces read-only transaction and atomic_quota_reserve against Postgres", async () => {
    if (!executor) return;

    const readRes = await executor.runReadOnly(
      (tx) => tx.query<{ ok: number }>("SELECT 1 AS ok"),
      { statementTimeoutMs: 3000, allowedSchemas: ["public"] },
    );
    expect(readRes.rows[0]?.ok).toBe(1);

    await expect(
      executor.runReadOnly(
        (tx) =>
          tx.query(
            "CREATE TABLE IF NOT EXISTS public.should_fail_ro (id INT)",
          ),
        { statementTimeoutMs: 3000, allowedSchemas: ["public"] },
      ),
    ).rejects.toMatchObject({ code: "25006" });

    const quota = new PgRpcQuotaStore({
      executor,
      maxCalls: 2,
      windowSeconds: 3600,
    });
    const actor = `ci-actor-${Date.now()}`;
    expect((await quota.reserve(actor, "query_readonly")).allowed).toBe(true);
    expect((await quota.reserve(actor, "query_readonly")).allowed).toBe(true);
    expect((await quota.reserve(actor, "query_readonly")).allowed).toBe(false);

    // Verify SET LOCAL ROLE mcp_reader enforces FORCE RLS on live PostgreSQL.
    await executor.queryDirect(
      "INSERT INTO public.documents (tenant_id, title, body) VALUES ('ci-a', 'Doc A', 'body a'), ('ci-b', 'Doc B', 'body b')",
    );
    const scoped = await executor.runReadOnly(
      (tx) => tx.query<{ title: string }>("SELECT title FROM public.documents ORDER BY id"),
      {
        statementTimeoutMs: 3000,
        allowedSchemas: ["public"],
        role: "mcp_reader",
        tenantId: "ci-a",
      },
    );
    expect(scoped.rows.map((r) => r.title)).toEqual(["Doc A"]);
  });
});
