import { describe, it, expect } from "vitest";
import {
  GuardPolicyEngine,
  InMemoryQuotaStore,
  KillSwitch,
} from "../../src/guard/policy.js";
import {
  formatSafeError,
  GuardError,
  redactSecrets,
} from "../../src/guard/redactor.js";

describe("redactSecrets and formatSafeError", () => {
  it("redacts connection strings, bearer tokens, API keys, JWTs, and known secrets", () => {
    const raw =
      "Failed postgres://admin:s3cr3t@db.host:5432/prod password=abc Bearer tok12345 sbp_1234567890 sk-abcdefghij eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig custom-secret-val";
    const cleaned = redactSecrets(raw, ["custom-secret-val"]);

    expect(cleaned).not.toContain("s3cr3t");
    expect(cleaned).not.toContain("password=abc");
    expect(cleaned).not.toContain("tok12345");
    expect(cleaned).not.toContain("sbp_1234567890");
    expect(cleaned).not.toContain("sk-abcdefghij");
    expect(cleaned).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(cleaned).not.toContain("custom-secret-val");
    expect(cleaned).toContain("[REDACTED]");
  });

  it("maps known PostgreSQL error codes safely and hides internal error details", () => {
    expect(formatSafeError({ code: "57014" })).toMatch(/timeout/i);
    expect(formatSafeError({ code: "25006" })).toMatch(/read-only/i);
    expect(formatSafeError({ code: "42P01" })).toMatch(/does not exist/i);
    expect(
      formatSafeError(new GuardError("CUSTOM", "Bad postgres://u:p@h/db")),
    ).toBe("Bad postgresql://[REDACTED]@h/db");
    expect(
      formatSafeError(new Error("connect ECONNREFUSED postgres://u:p@10.0.0.5/db")),
    ).not.toContain("10.0.0.5");
  });
});

describe("KillSwitch and GuardPolicyEngine", () => {
  it("trips automatically after consecutive violations and requires operator note to reset", async () => {
    const killSwitch = new KillSwitch();
    const policy = new GuardPolicyEngine({
      quotaStore: new InMemoryQuotaStore({ maxCalls: 10, windowSeconds: 60 }),
      maxConsecutiveViolations: 3,
      killSwitch,
    });

    policy.recordViolation("SQL_MUTATION_BLOCKED");
    policy.recordViolation("SQL_MUTATION_BLOCKED");
    expect(killSwitch.active).toBe(false);

    // A valid call resets the streak.
    policy.recordSuccess();
    policy.recordViolation("SCHEMA_FORBIDDEN");
    policy.recordViolation("SCHEMA_FORBIDDEN");
    expect(killSwitch.active).toBe(false);

    policy.recordViolation("FUNCTION_BLOCKED");
    expect(killSwitch.active).toBe(true);

    await expect(
      policy.authorizeToolCall("agent-1", "query_readonly"),
    ).rejects.toThrow(/kill switch/i);

    expect(() => killSwitch.manualReset("   ")).toThrow(GuardError);
    killSwitch.manualReset("Reviewed incident #42 and fixed agent prompt.");
    expect(killSwitch.active).toBe(false);

    const reservation = await policy.authorizeToolCall("agent-1", "query_readonly");
    expect(reservation.allowed).toBe(true);
    expect(reservation.remaining).toBe(9);
  });

  it("enforces in-memory quota limits per actor and tool", async () => {
    const store = new InMemoryQuotaStore({ maxCalls: 2, windowSeconds: 60 });

    const r1 = await store.reserve("actor-a", "query_readonly");
    const r2 = await store.reserve("actor-a", "query_readonly");
    const r3 = await store.reserve("actor-a", "query_readonly");
    const rOther = await store.reserve("actor-b", "query_readonly");

    expect(r1).toEqual({ allowed: true, used: 1, remaining: 1 });
    expect(r2).toEqual({ allowed: true, used: 2, remaining: 0 });
    expect(r3).toEqual({ allowed: false, used: 2, remaining: 0 });
    expect(rOther).toEqual({ allowed: true, used: 1, remaining: 1 });
  });
});
