/** Static AST helpers shared by the analyzer. */
import type { StatementKind } from './types';

export const LITERAL_TYPES = new Set([
  'number', 'bigint', 'single_quote_string', 'string', 'bool', 'boolean', 'null', 'hex_string',
  'full_hex_string', 'natural_string', 'bit_string', 'star', 'default', 'datatype', 'collate',
]);
export const CONTAINER_TYPES = new Set(['binary_expr', 'unary_expr', 'case', 'when', 'else', 'cast', 'expr_list', 'interval', 'window', 'window_func']);
const SYSTEM_DBS = new Set(['information_schema', 'pg_catalog', 'sys', 'mysql', 'performance_schema', 'temp', 'sqlite_temp_master']);

export function isSystemTable(name: string, db: string | null): boolean {
  const n = name.toLowerCase();
  if (db && SYSTEM_DBS.has(db.toLowerCase())) return true;
  return n.startsWith('sqlite_') || n.startsWith('pg_') || n === 'information_schema' || n === 'sysobjects' || n === 'syscolumns';
}

export function statementKind(type: string): StatementKind {
  switch (type) {
    case 'select':
      return 'select';
    case 'update':
      return 'update';
    case 'delete':
      return 'delete';
    case 'insert':
    case 'replace':
      return 'insert';
    case 'create':
    case 'drop':
    case 'alter':
    case 'truncate':
    case 'rename':
      return 'ddl';
    default:
      return 'other';
  }
}

export const nameOf = (v: unknown): string => {
  if (typeof v === 'string') return v;
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    if (typeof o.value === 'string') return o.value;
    if (o.expr) return nameOf(o.expr);
  }
  return '';
};
