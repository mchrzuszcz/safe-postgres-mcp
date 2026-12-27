import { parse, type Statement } from "pgsql-ast-parser";
import { GuardError } from "./redactor.js";

export const DEFAULT_ALLOWED_SCHEMAS = ["public"] as const;
export const DEFAULT_MAX_SQL_LENGTH = 8192;
export const DEFAULT_MAX_ROWS = 100;
export const HARD_MAX_ROWS = 500;

export const DEFAULT_BLOCKED_FUNCTIONS = [
  "pg_read_file",
  "pg_read_binary_file",
  "pg_ls_dir",
  "pg_stat_file",
  "lo_import",
  "lo_export",
  "lo_get",
  "lo_put",
  "dblink",
  "dblink_exec",
  "dblink_connect",
  "dblink_connect_u",
  "pg_sleep",
  "pg_sleep_for",
  "pg_sleep_until",
  "pg_terminate_backend",
  "pg_cancel_backend",
  "set_config",
  "current_setting",
  "pg_reload_conf",
  "pg_rotate_logfile",
  "pg_switch_wal",
  "pg_create_restore_point",
  "query_to_xml",
] as const;

const ALLOWED_ROOT_TYPES = new Set<string>([
  "select",
  "union",
  "union all",
  "values",
  "with",
  "with recursive",
]);

const FORBIDDEN_NODE_TYPES = new Set<string>([
  "insert",
  "update",
  "delete",
  "create table",
  "create sequence",
  "create index",
  "create extension",
  "create view",
  "create materialized view",
  "refresh materialized view",
  "create schema",
  "create enum",
  "create composite type",
  "create function",
  "alter table",
  "alter index",
  "alter sequence",
  "alter enum",
  "drop table",
  "drop sequence",
  "drop index",
  "drop type",
  "drop trigger",
  "drop function",
  "truncate table",
  "comment",
  "prepare",
  "deallocate",
  "set",
  "set timezone",
  "set names",
  "begin",
  "start transaction",
  "commit",
  "rollback",
  "do",
  "raise",
  "show",
  "create tablespace",
]);

const IDENTIFIER_RE = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

export interface SqlGuardOptions {
  allowedSchemas?: readonly string[];
  maxSqlLength?: number;
  maxRows?: number;
  blockedFunctions?: readonly string[];
}

export interface ValidatedQuery {
  normalizedSql: string;
  wrappedLimitSql: string;
  explainSql: string;
  effectiveMaxRows: number;
  referencedTables: string[];
}

/**
 * Validate a PostgreSQL identifier (schema, table, or role name) strictly.
 */
export function validateIdentifier(value: string, label: string): string {
  const trimmed = value.trim();
  if (!IDENTIFIER_RE.test(trimmed)) {
    throw new GuardError(
      "INVALID_IDENTIFIER",
      `Invalid ${label} identifier. Use letters, digits, and underscores only.`,
    );
  }
  return trimmed;
}

function stripTrailingSemicolon(sql: string): string {
  const trimmed = sql.trim();
  if (trimmed.endsWith(";")) {
    return trimmed.slice(0, -1).trim();
  }
  return trimmed;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function inspectAstNode(
  node: unknown,
  allowedSchemas: Set<string>,
  blockedFunctions: Set<string>,
  referencedTables: Set<string>,
): void {
  if (Array.isArray(node)) {
    for (const item of node) {
      inspectAstNode(item, allowedSchemas, blockedFunctions, referencedTables);
    }
    return;
  }

  if (!isRecord(node)) {
    return;
  }

  const nodeType = node.type;
  if (typeof nodeType === "string") {
    if (FORBIDDEN_NODE_TYPES.has(nodeType)) {
      throw new GuardError(
        "SQL_MUTATION_BLOCKED",
        `Disallowed SQL operation '${nodeType}'. Only read-only SELECT queries are permitted.`,
      );
    }

    // Block row-level locking clauses such as SELECT ... FOR UPDATE / FOR SHARE.
    if (nodeType === "select" && node.for !== undefined && node.for !== null) {
      throw new GuardError(
        "SQL_LOCKING_BLOCKED",
        "Row-locking clauses (FOR UPDATE / FOR SHARE) are not allowed.",
      );
    }

    // Inspect table references and enforce schema allowlist.
    if (nodeType === "table" && isRecord(node.name)) {
      const tableName =
        typeof node.name.name === "string" ? node.name.name.toLowerCase() : undefined;
      const schemaName =
        typeof node.name.schema === "string" ? node.name.schema.toLowerCase() : undefined;

      if (schemaName !== undefined && !allowedSchemas.has(schemaName)) {
        throw new GuardError(
          "SCHEMA_FORBIDDEN",
          `Access to schema '${schemaName}' is forbidden by policy.`,
        );
      }

      // Block unqualified system catalog relations (pg_roles, pg_settings, pg_stat_activity, etc.)
      // because PostgreSQL resolves pg_catalog implicitly even when search_path excludes it.
      if (
        schemaName === undefined &&
        tableName !== undefined &&
        tableName.startsWith("pg_") &&
        !allowedSchemas.has("pg_catalog")
      ) {
        throw new GuardError(
          "SCHEMA_FORBIDDEN",
          `Access to system catalog relation '${tableName}' is forbidden by policy.`,
        );
      }

      if (tableName !== undefined) {
        referencedTables.add(schemaName ? `${schemaName}.${tableName}` : tableName);
      }
    }

    // Inspect function calls for dangerous builtins and forbidden schemas.
    if (nodeType === "call" && isRecord(node.function)) {
      const fnName =
        typeof node.function.name === "string"
          ? node.function.name.toLowerCase()
          : undefined;
      const fnSchema =
        typeof node.function.schema === "string"
          ? node.function.schema.toLowerCase()
          : undefined;

      if (fnSchema !== undefined && !allowedSchemas.has(fnSchema)) {
        throw new GuardError(
          "SCHEMA_FORBIDDEN",
          `Calling functions in schema '${fnSchema}' is forbidden by policy.`,
        );
      }

      if (fnName !== undefined && blockedFunctions.has(fnName)) {
        throw new GuardError(
          "FUNCTION_BLOCKED",
          `Function '${fnName}' is blocked by security policy.`,
        );
      }
    }
  }

  for (const [key, value] of Object.entries(node)) {
    if (key === "_location") continue;
    inspectAstNode(value, allowedSchemas, blockedFunctions, referencedTables);
  }
}

function assertReadOnlyStatement(
  stmt: Statement,
  allowedSchemas: Set<string>,
  blockedFunctions: Set<string>,
  referencedTables: Set<string>,
): void {
  if (!ALLOWED_ROOT_TYPES.has(stmt.type)) {
    throw new GuardError(
      "SQL_MUTATION_BLOCKED",
      `Statement type '${stmt.type}' is not allowed. Only read-only SELECT queries are permitted.`,
    );
  }

  inspectAstNode(stmt, allowedSchemas, blockedFunctions, referencedTables);
}

/**
 * Parse and validate a SQL query using pgsql-ast-parser to ensure it is a
 * single, read-only query without mutating CTEs, locking clauses, blocked
 * functions, or unauthorized schema references.
 */
export function validateReadOnlySql(
  rawSql: string,
  options: SqlGuardOptions = {},
): ValidatedQuery {
  const maxSqlLength = options.maxSqlLength ?? DEFAULT_MAX_SQL_LENGTH;
  const requestedMaxRows = options.maxRows ?? DEFAULT_MAX_ROWS;
  const effectiveMaxRows = Math.max(1, Math.min(requestedMaxRows, HARD_MAX_ROWS));

  const allowedSchemas = new Set(
    (options.allowedSchemas ?? DEFAULT_ALLOWED_SCHEMAS).map((s) => s.toLowerCase()),
  );
  const blockedFunctions = new Set(
    (options.blockedFunctions ?? DEFAULT_BLOCKED_FUNCTIONS).map((fn) =>
      fn.toLowerCase(),
    ),
  );

  if (rawSql.includes("\0")) {
    throw new GuardError("INVALID_SQL", "SQL query cannot contain NUL bytes.");
  }

  const normalizedSql = stripTrailingSemicolon(rawSql);
  if (!normalizedSql) {
    throw new GuardError("INVALID_SQL", "SQL query cannot be empty.");
  }
  if (normalizedSql.length > maxSqlLength) {
    throw new GuardError(
      "SQL_TOO_LONG",
      `SQL query exceeds maximum length of ${maxSqlLength} characters.`,
    );
  }

  let statements: Statement[];
  try {
    statements = parse(normalizedSql);
  } catch {
    throw new GuardError(
      "SQL_PARSE_ERROR",
      "SQL query could not be parsed as valid PostgreSQL syntax.",
    );
  }

  if (statements.length !== 1) {
    throw new GuardError(
      "MULTI_STATEMENT_BLOCKED",
      "Exactly one SQL statement is allowed per request.",
    );
  }

  const root = statements[0];
  if (!root) {
    throw new GuardError("INVALID_SQL", "SQL query cannot be empty.");
  }

  const referencedTables = new Set<string>();
  assertReadOnlyStatement(root, allowedSchemas, blockedFunctions, referencedTables);

  return {
    normalizedSql,
    wrappedLimitSql: `SELECT * FROM (${normalizedSql}) AS _pg_guard_subq LIMIT ${effectiveMaxRows + 1}`,
    explainSql: `EXPLAIN (FORMAT JSON) ${normalizedSql}`,
    effectiveMaxRows,
    referencedTables: [...referencedTables].sort(),
  };
}
