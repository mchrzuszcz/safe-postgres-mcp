export {
  DEFAULT_ALLOWED_SCHEMAS,
  DEFAULT_BLOCKED_FUNCTIONS,
  DEFAULT_MAX_ROWS,
  DEFAULT_MAX_SQL_LENGTH,
  HARD_MAX_ROWS,
  validateIdentifier,
  validateReadOnlySql,
  type SqlGuardOptions,
  type ValidatedQuery,
} from "./guard/sql-guard.js";

export {
  formatSafeError,
  GuardError,
  redactSecrets,
} from "./guard/redactor.js";

export {
  GuardPolicyEngine,
  InMemoryQuotaStore,
  KillSwitch,
  PgRpcQuotaStore,
  type KillSwitchState,
  type PolicyEngineOptions,
  type QuotaReservation,
  type QuotaStore,
} from "./guard/policy.js";

export type {
  QueryResult,
  ReadOnlyTx,
  ReadOnlyTxOptions,
  SqlExecutor,
} from "./db/executor.js";

export { PgExecutor, type PgExecutorOptions } from "./db/pg-executor.js";

export {
  describeSchemaTable,
  listAllowedSchemas,
  listSchemaTables,
  type ColumnSummary,
  type TableDescription,
  type TableSummary,
} from "./db/introspection.js";

export {
  createSafePostgresMcpServer,
  startSafePostgresStdioServer,
  type SafePostgresMcpDeps,
  type StartStdioConfig,
} from "./mcp/server.js";
