import { GuardError } from "../guard/redactor.js";
import type { ReadOnlyTx } from "./executor.js";

export interface TableSummary {
  name: string;
  kind: string;
  rlsEnabled: boolean;
}

export interface ColumnSummary {
  name: string;
  dataType: string;
  nullable: boolean;
  defaultValue: string | null;
}

export interface TableDescription {
  schema: string;
  table: string;
  rlsEnabled: boolean;
  primaryKey: string[];
  columns: ColumnSummary[];
}

/**
 * Return the subset of allowedSchemas that currently exist in the database.
 */
export async function listAllowedSchemas(
  tx: ReadOnlyTx,
  allowedSchemas: readonly string[],
): Promise<string[]> {
  const result = await tx.query<{ schema_name: string }>(
    "SELECT nspname AS schema_name FROM pg_namespace WHERE nspname = ANY($1::text[]) ORDER BY nspname",
    [allowedSchemas],
  );
  return result.rows.map((r) => r.schema_name);
}

/**
 * List base tables, views, materialized views, and partitioned tables in a schema.
 */
export async function listSchemaTables(
  tx: ReadOnlyTx,
  schema: string,
): Promise<TableSummary[]> {
  const result = await tx.query<{
    table_name: string;
    table_kind: string;
    rls_enabled: boolean;
  }>(
    `SELECT c.relname AS table_name,
            CASE c.relkind
              WHEN 'r' THEN 'table'
              WHEN 'v' THEN 'view'
              WHEN 'm' THEN 'materialized_view'
              WHEN 'p' THEN 'partitioned_table'
              ELSE c.relkind::text
            END AS table_kind,
            c.relrowsecurity AS rls_enabled
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = $1
        AND c.relkind IN ('r', 'v', 'm', 'p')
      ORDER BY c.relname`,
    [schema],
  );

  return result.rows.map((r) => ({
    name: r.table_name,
    kind: r.table_kind,
    rlsEnabled: Boolean(r.rls_enabled),
  }));
}

/**
 * Inspect columns, primary keys, and Row Level Security status for a single table.
 */
export async function describeSchemaTable(
  tx: ReadOnlyTx,
  schema: string,
  table: string,
): Promise<TableDescription> {
  const tableMeta = await tx.query<{ rls_enabled: boolean }>(
    `SELECT c.relrowsecurity AS rls_enabled
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = $1 AND c.relname = $2`,
    [schema, table],
  );

  if (tableMeta.rows.length === 0) {
    throw new GuardError(
      "TABLE_NOT_FOUND",
      `Table '${schema}.${table}' was not found.`,
    );
  }

  const columns = await tx.query<{
    column_name: string;
    data_type: string;
    is_nullable: boolean;
    default_value: string | null;
  }>(
    `SELECT a.attname AS column_name,
            pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
            NOT a.attnotnull AS is_nullable,
            pg_get_expr(ad.adbin, ad.adrelid) AS default_value
       FROM pg_attribute a
       JOIN pg_class c ON c.oid = a.attrelid
       JOIN pg_namespace n ON n.oid = c.relnamespace
       LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
      WHERE n.nspname = $1
        AND c.relname = $2
        AND a.attnum > 0
        AND NOT a.attisdropped
      ORDER BY a.attnum`,
    [schema, table],
  );

  const pk = await tx.query<{ column_name: string }>(
    `SELECT a.attname AS column_name
       FROM pg_index i
       JOIN pg_class c ON c.oid = i.indrelid
       JOIN pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey)
      WHERE n.nspname = $1
        AND c.relname = $2
        AND i.indisprimary
      ORDER BY a.attnum`,
    [schema, table],
  );

  return {
    schema,
    table,
    rlsEnabled: Boolean(tableMeta.rows[0]?.rls_enabled),
    primaryKey: pk.rows.map((r) => r.column_name),
    columns: columns.rows.map((c) => ({
      name: c.column_name,
      dataType: c.data_type,
      nullable: Boolean(c.is_nullable),
      defaultValue: c.default_value,
    })),
  };
}
