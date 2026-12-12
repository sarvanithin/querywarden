/** Public types for the querywarden engine. */

export type StatementKind = 'select' | 'update' | 'delete' | 'insert' | 'ddl' | 'other';

export type DecisionKind = 'allow' | 'rewrite' | 'block';

export type ReasonCode =
  | 'SIZE_LIMIT'
  | 'CONTROL_CHAR'
  | 'NON_ASCII'
  | 'COMMENT'
  | 'EXECUTABLE_COMMENT'
  | 'MULTI_STATEMENT'
  | 'RESERVED_IDENTIFIER'
  | 'SUSPICIOUS_IDENTIFIER'
  | 'PARSE_ERROR'
  | 'STATEMENT_DENIED'
  | 'UNKNOWN_TABLE'
  | 'TABLE_DENIED'
  | 'SYSTEM_CATALOG'
  | 'SCHEMA_QUALIFIED'
  | 'TABLE_FUNCTION'
  | 'COLUMN_DENIED'
  | 'MASKED_COLUMN_IN_DML'
  | 'UPDATE_COLUMN_DENIED'
  | 'FUNCTION_DENIED'
  | 'TIME_BASED_FUNCTION'
  | 'FILE_EXEC_FUNCTION'
  | 'SYSTEM_INFO_FUNCTION'
  | 'CTE_SHADOWS_TABLE'
  | 'RECURSIVE_CTE'
  | 'BIND_PARAMETER'
  | 'LIMIT_NOT_LITERAL'
  | 'UNSUPPORTED_SYNTAX'
  | 'INVARIANT_VIOLATION'
  | 'ROW_FILTER'
  | 'COLUMN_MASK'
  | 'LIMIT_ADDED'
  | 'LIMIT_CLAMPED';

export interface Reason {
  code: ReasonCode;
  /** 'block' reasons make the decision a block; 'rewrite' reasons describe changes. */
  severity: 'block' | 'rewrite';
  message: string;
}

export interface Identity {
  /** Free-form agent identifier, recorded in the audit log. */
  agentId: string;
  /** Tenant the agent acts for. Bound into row filters as a literal. */
  tenant: string | number;
}

export interface TableSchema {
  /** Column names in declaration order (original case). */
  columns: string[];
}

export interface Schema {
  /** Keyed by lower-case table name. */
  tables: Record<string, TableSchema & { name: string }>;
}

export interface ColumnRules {
  /** Columns readable as-is. '*' means every column not denied or masked. */
  allow?: string[] | '*';
  /** Columns that may never be read or referenced. */
  deny?: string[];
  /** Column name -> SQL expression over the same table that replaces it. */
  mask?: Record<string, string>;
}

export interface TablePolicy {
  /** Boolean SQL expression over the table; `:tenant` is bound from the identity. */
  rowFilter?: string;
  columns?: ColumnRules;
  /** Columns an UPDATE may set (only when the role allows 'update'). */
  updatable?: string[];
}

export interface PolicySpec {
  role: string;
  description?: string;
  statements: StatementKind[];
  maxRows?: number;
  allowComments?: boolean;
  allowNonAscii?: boolean;
  allowCte?: boolean;
  allowRecursiveCte?: boolean;
  maxSqlLength?: number;
  functions?: { allow?: string[]; deny?: string[] };
  /** Table name -> rules. The key '*' applies to every schema table not listed. */
  tables: Record<string, TablePolicy>;
}

export interface Decision {
  decision: DecisionKind;
  reasons: Reason[];
  /** SQL to execute (regenerated from the checked AST). Null when blocked. */
  sql: string | null;
  original: string;
  /** The parsed query re-printed before any rewrite (for diffs). Null if it did not parse. */
  canonical: string | null;
  statement: StatementKind | null;
  /** Base tables touched, lower-case. */
  tables: string[];
  role: string;
  tenant: string;
  /** Wall time spent deciding, microseconds. */
  elapsedUs: number;
}
