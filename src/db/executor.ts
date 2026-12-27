export interface QueryResult<R = Record<string, unknown>> {
  rows: R[];
  fields: string[];
}

export interface ReadOnlyTx {
  query<R = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<QueryResult<R>>;
}

export interface ReadOnlyTxOptions {
  statementTimeoutMs: number;
  allowedSchemas: readonly string[];
  tenantId?: string;
  role?: string;
}

/**
 * Abstraction over PostgreSQL drivers (pg.Pool in production, PGlite in local tests).
 * All agent-supplied SQL must run strictly through runReadOnly().
 */
export interface SqlExecutor {
  readonly knownSecrets: readonly string[];
  runReadOnly<T>(
    fn: (tx: ReadOnlyTx) => Promise<T>,
    options: ReadOnlyTxOptions,
  ): Promise<T>;
  queryDirect<R = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<{ rows: R[] }>;
  close(): Promise<void>;
}
