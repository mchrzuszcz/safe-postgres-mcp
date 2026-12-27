import * as fs from "node:fs";
import * as path from "node:path";
import { PGlite } from "@electric-sql/pglite";
import type {
  QueryResult,
  ReadOnlyTx,
  ReadOnlyTxOptions,
  SqlExecutor,
} from "../../src/db/executor.js";
import { validateIdentifier } from "../../src/guard/sql-guard.js";

const MIGRATION_PATH = path.resolve(
  import.meta.dirname,
  "..",
  "..",
  "supabase",
  "migrations",
  "20260101000000_mcp_guard_schema.sql",
);

/**
 * In-memory PostgreSQL executor powered by PGlite (real Postgres WASM).
 * Mirrors PgExecutor's read-only transaction, statement_timeout, search_path,
 * optional tenant RLS context, and unconditional ROLLBACK semantics.
 */
export class PgliteExecutor implements SqlExecutor {
  readonly db: PGlite;
  readonly knownSecrets: readonly string[];

  private constructor(db: PGlite, knownSecrets: readonly string[]) {
    this.db = db;
    this.knownSecrets = knownSecrets;
  }

  static async create(options: {
    seedDocuments?: boolean;
    knownSecrets?: readonly string[];
  } = {}): Promise<PgliteExecutor> {
    const db = new PGlite();
    await db.waitReady;

    const migrationSql = fs.readFileSync(MIGRATION_PATH, "utf-8");
    await db.exec(migrationSql);

    if (options.seedDocuments !== false) {
      await db.exec(`
        INSERT INTO public.documents (tenant_id, title, body) VALUES
          ('tenant-a', 'Alpha Runbook', 'Internal notes for tenant A.'),
          ('tenant-a', 'Alpha Metrics', 'Latency report for tenant A.'),
          ('tenant-b', 'Beta Secret', 'Confidential memo for tenant B.');
      `);
    }

    return new PgliteExecutor(db, options.knownSecrets ?? []);
  }

  async runReadOnly<T>(
    fn: (tx: ReadOnlyTx) => Promise<T>,
    options: ReadOnlyTxOptions,
  ): Promise<T> {
    const timeoutMs = Math.max(100, Math.min(Math.trunc(options.statementTimeoutMs), 60_000));
    const safeSchemas = options.allowedSchemas.map((s) => validateIdentifier(s, "schema"));
    const safeRole = options.role !== undefined ? validateIdentifier(options.role, "role") : undefined;

    await this.db.query("BEGIN TRANSACTION READ ONLY");
    try {
      await this.db.query(`SET LOCAL statement_timeout = '${timeoutMs}'`);
      if (safeRole !== undefined) {
        await this.db.query(`SET LOCAL ROLE ${safeRole}`);
      }
      if (safeSchemas.length > 0) {
        await this.db.query(`SET LOCAL search_path = ${safeSchemas.join(", ")}`);
      }
      if (options.tenantId !== undefined) {
        await this.db.query("SELECT set_config('app.tenant_id', $1, true)", [
          options.tenantId,
        ]);
      }

      const tx: ReadOnlyTx = {
        query: async <R = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<QueryResult<R>> => {
          const res = await this.db.query<R>(sql, params ? [...params] : undefined);
          return {
            rows: res.rows,
            fields: res.fields.map((f) => f.name),
          };
        },
      };

      return await fn(tx);
    } finally {
      try {
        await this.db.query("ROLLBACK");
      } catch {
        // Ignore rollback failure if transaction was already closed.
      }
    }
  }

  async queryDirect<R = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<{ rows: R[] }> {
    const res = await this.db.query<R>(sql, params ? [...params] : undefined);
    return { rows: res.rows };
  }

  async close(): Promise<void> {
    await this.db.close();
  }
}
