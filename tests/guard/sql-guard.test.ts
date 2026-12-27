import { describe, it, expect } from "vitest";
import { GuardError } from "../../src/guard/redactor.js";
import {
  validateIdentifier,
  validateReadOnlySql,
} from "../../src/guard/sql-guard.js";

describe("validateReadOnlySql", () => {
  it("accepts valid read-only SELECT, JOIN, CTE, UNION, and trailing semicolon", () => {
    const simple = validateReadOnlySql("SELECT id, title FROM public.documents;");
    expect(simple.normalizedSql).toBe("SELECT id, title FROM public.documents");
    expect(simple.wrappedLimitSql).toContain("LIMIT 101");
    expect(simple.explainSql).toBe(
      "EXPLAIN (FORMAT JSON) SELECT id, title FROM public.documents",
    );
    expect(simple.referencedTables).toEqual(["public.documents"]);

    const cte = validateReadOnlySql(`
      WITH recent AS (
        SELECT id, tenant_id FROM documents WHERE id > 0
      )
      SELECT r.id FROM recent r
      UNION ALL
      SELECT id FROM documents WHERE tenant_id = 'tenant-a'
    `);
    expect(cte.effectiveMaxRows).toBe(100);
    expect(cte.referencedTables).toContain("documents");

    const recursive = validateReadOnlySql(`
      WITH RECURSIVE nums(n) AS (
        SELECT 1
        UNION ALL
        SELECT n + 1 FROM nums WHERE n < 5
      )
      SELECT n FROM nums
    `);
    expect(recursive.normalizedSql).toContain("WITH RECURSIVE");
  });

  it("clamps requested maxRows to hard cap of 500", () => {
    const res = validateReadOnlySql("SELECT 1", { maxRows: 99999 });
    expect(res.effectiveMaxRows).toBe(500);
    expect(res.wrappedLimitSql).toContain("LIMIT 501");
  });

  it("blocks mutations, DDL, stacked queries, and mutating CTEs", () => {
    const blockedQueries = [
      "INSERT INTO documents (tenant_id, title, body) VALUES ('a', 'b', 'c')",
      "UPDATE documents SET title = 'hacked'",
      "DELETE FROM documents WHERE id = 1",
      "DROP TABLE documents",
      "ALTER TABLE documents ADD COLUMN x TEXT",
      "TRUNCATE TABLE documents",
      "CREATE TABLE evil (id INT)",
      "CREATE FUNCTION evil() RETURNS INT LANGUAGE sql AS 'SELECT 1'",
      "SELECT 1; DROP TABLE documents",
      "WITH removed AS (DELETE FROM documents RETURNING id) SELECT * FROM removed",
      "WITH inserted AS (INSERT INTO documents (tenant_id, title, body) VALUES ('a','b','c') RETURNING id) SELECT * FROM inserted",
      "SELECT * FROM documents FOR UPDATE",
      "SET statement_timeout = 0",
      "DO $$ BEGIN PERFORM 1; END $$",
      "BEGIN",
      "COMMIT",
      "ROLLBACK",
    ];

    for (const sql of blockedQueries) {
      expect(
        () => validateReadOnlySql(sql),
        `expected block for: ${sql}`,
      ).toThrow(GuardError);
    }
  });

  it("blocks dangerous PostgreSQL functions and disallowed schemas", () => {
    const blocked = [
      "SELECT pg_read_file('/etc/passwd')",
      "SELECT pg_sleep(10)",
      "SELECT dblink('host=evil', 'SELECT 1')",
      "SELECT set_config('app.tenant_id', 'tenant-b', true)",
      "SELECT current_setting('app.tenant_id')",
      "SELECT pg_terminate_backend(123)",
      "SELECT pg_catalog.pg_read_file('/etc/passwd')",
      "SELECT * FROM pg_catalog.pg_shadow",
      "SELECT * FROM pg_roles",
      "SELECT * FROM pg_settings",
      "SELECT * FROM pg_stat_activity",
      "COPY documents TO PROGRAM 'id'",
      "SELECT * FROM auth.users",
      "SELECT * FROM vault.decrypted_secrets",
      "SELECT * FROM information_schema.tables",
    ];

    for (const sql of blocked) {
      expect(
        () => validateReadOnlySql(sql, { allowedSchemas: ["public"] }),
        `expected block for: ${sql}`,
      ).toThrow(GuardError);
    }
  });

  it("rejects empty SQL, NUL bytes, excessive length, and invalid syntax", () => {
    expect(() => validateReadOnlySql("")).toThrow(GuardError);
    expect(() => validateReadOnlySql("   ;  ")).toThrow(GuardError);
    expect(() => validateReadOnlySql("SELECT 1\0")).toThrow(GuardError);
    expect(() =>
      validateReadOnlySql("SELECT " + "1".repeat(9000), { maxSqlLength: 100 }),
    ).toThrow(GuardError);
    expect(() => validateReadOnlySql("SELECT FROM WHERE")).toThrow(GuardError);
  });
});

describe("validateIdentifier", () => {
  it("accepts safe SQL identifiers and rejects injection attempts", () => {
    expect(validateIdentifier("public", "schema")).toBe("public");
    expect(validateIdentifier("user_events_2026", "table")).toBe("user_events_2026");

    expect(() => validateIdentifier("public; DROP TABLE x", "schema")).toThrow(
      GuardError,
    );
    expect(() => validateIdentifier("1bad", "table")).toThrow(GuardError);
    expect(() => validateIdentifier("a-b", "table")).toThrow(GuardError);
    expect(() => validateIdentifier("", "schema")).toThrow(GuardError);
  });
});
