import { Pool, type PoolConfig } from "pg";
import { validateIdentifier } from "../guard/sql-guard.js";
import type {
  QueryResult,
  ReadOnlyTx,
  ReadOnlyTxOptions,
  SqlExecutor,
} from "./executor.js";

export interface PgExecutorOptions {
  connectionString: string;
  maxConnections?: number;
  ssl?: PoolConfig["ssl"];
}

/**
 * Production PostgreSQL executor backed by pg.Pool.
 * Enforces BEGIN TRANSACTION READ ONLY, SET LOCAL statement_timeout,
 * search_path allowlisting, optional tenant RLS context, and unconditional ROLLBACK.
 */
export class PgExecutor implements SqlExecutor {
  private readonly pool: Pool;
  readonly knownSecrets: readonly string[];

  constructor(options: PgExecutorOptions) {
    this.knownSecrets = [options.connectionString];
    this.pool = new Pool({
      connectionString: options.connectionString,
      max: options.maxConnections ?? 5,
      ...(options.ssl !== undefined ? { ssl: options.ssl } : {}),
    });
  }

  async runReadOnly<T>(
    fn: (tx: ReadOnlyTx) => Promise<T>,
    options: ReadOnlyTxOptions,
  ): Promise<T> {
    const client = await this.pool.connect();
    const timeoutMs = Math.max(100, Math.min(Math.trunc(options.statementTimeoutMs), 60_000));
    const safeSchemas = options.allowedSchemas.map((s) => validateIdentifier(s, "schema"));
    const safeRole = options.role !== undefined ? validateIdentifier(options.role, "role") : undefined;

    try {
      await client.query("BEGIN TRANSACTION READ ONLY");
      await client.query(`SET LOCAL statement_timeout = '${timeoutMs}'`);
      if (safeRole !== undefined) {
        await client.query(`SET LOCAL ROLE ${safeRole}`);
      }
      if (safeSchemas.length > 0) {
        await client.query(`SET LOCAL search_path = ${safeSchemas.join(", ")}`);
      }
      if (options.tenantId !== undefined) {
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [
          options.tenantId,
        ]);
      }

      const tx: ReadOnlyTx = {
        async query<R = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<QueryResult<R>> {
          const result = await client.query(sql, params ? [...params] : undefined);
          return {
            rows: result.rows as R[],
            fields: result.fields.map((f) => f.name),
          };
        },
      };

      return await fn(tx);
    } finally {
      try {
        await client.query("ROLLBACK");
      } catch {
        // Ignore rollback failure on broken connection; pool release handles cleanup.
      } finally {
        client.release();
      }
    }
  }

  async queryDirect<R = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<{ rows: R[] }> {
    const result = await this.pool.query(sql, params ? [...params] : undefined);
    return { rows: result.rows as R[] };
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
