/**
 * AST construction helpers for rewrites: secure views, tenant binding, LIMIT.
 *
 * The central idea: every base-table reference the policy restricts is replaced
 * by a derived table `(SELECT <allowed cols, masked cols> FROM t WHERE <filter>) AS alias`.
 * Because the restriction is applied at the source, it holds no matter where the
 * reference appears (joins, subqueries, CTEs, set operations) and no matter what
 * the surrounding query does with the columns (functions, predicates, UNION).
 */
import type { CompiledTable } from '../policy/compile';
import type { Ast } from './parse';

export function clone<T>(x: T): T {
  return JSON.parse(JSON.stringify(x)) as T;
}

export function tenantLiteral(tenant: string | number): Ast {
  if (typeof tenant === 'number') {
    if (!Number.isSafeInteger(tenant)) throw new Error('tenant must be a safe integer or identifier string');
    return { type: 'number', value: tenant };
  }
  if (!/^[A-Za-z0-9_.-]{1,64}$/.test(tenant)) throw new Error('tenant must match [A-Za-z0-9_.-]{1,64}');
  if (/^-?\d{1,15}$/.test(tenant)) return { type: 'number', value: Number(tenant) };
  return { type: 'single_quote_string', value: tenant };
}

/** Replace `:tenant` parameters in a policy expression with the bound literal. */
export function bindTenant(expr: Ast, literal: Ast): Ast {
  const walk = (n: unknown): unknown => {
    if (Array.isArray(n)) return n.map(walk);
    if (n === null || typeof n !== 'object') return n;
    const o = n as Ast;
    if (o.type === 'param' && String(o.value).toLowerCase() === 'tenant') return clone(literal);
    const out: Ast = {};
    for (const k of Object.keys(o)) out[k] = walk(o[k]);
    return out;
  };
  return walk(expr) as Ast;
}

export const colRef = (column: string): Ast => ({ type: 'column_ref', table: null, column, collate: null });

export interface ViewBuild {
  view: Ast;
  /** Nodes created by the engine; the invariant sweep skips them. */
  trusted: Ast;
  maskedColumns: string[];
  empty: boolean;
}

/** Build `(SELECT ... FROM table WHERE filter)` for a restricted table. */
export function buildSecureView(
  table: CompiledTable,
  schemaName: string,
  columns: string[],
  status: (col: string) => 'allow' | 'mask' | 'deny',
  tenant: Ast,
): ViewBuild {
  const restricts = table.masks.size > 0 || table.deny.size > 0 || !table.allowAll;
  const maskedColumns: string[] = [];
  let projection: Ast[];
  if (!restricts) {
    projection = [{ expr: { type: 'column_ref', table: null, column: '*' }, as: null }];
  } else {
    projection = [];
    for (const c of columns) {
      const st = status(c);
      if (st === 'deny') continue;
      if (st === 'mask') {
        maskedColumns.push(c);
        projection.push({ expr: bindTenant(table.masks.get(c.toLowerCase()) as Ast, tenant), as: c });
      } else projection.push({ expr: colRef(c), as: null });
    }
  }
  const view: Ast = {
    with: null,
    type: 'select',
    options: null,
    distinct: null,
    columns: projection,
    from: [{ db: null, table: schemaName, as: null }],
    where: table.rowFilter ? { ...bindTenant(table.rowFilter, tenant), parentheses: true } : null,
    groupby: null,
    having: null,
    orderby: null,
    limit: null,
    for_update: null,
  };
  return { view, trusted: view, maskedColumns, empty: projection.length === 0 };
}

/** AND a bound row filter onto an existing WHERE (used for UPDATE/DELETE). */
export function andFilter(where: Ast | null, filter: Ast): Ast {
  filter.parentheses = true;
  if (!where) return filter;
  where.parentheses = true;
  return { type: 'binary_expr', operator: 'AND', left: where, right: filter };
}

export type LimitOutcome =
  | { kind: 'unchanged' }
  | { kind: 'added'; max: number }
  | { kind: 'clamped'; from: number; max: number }
  | { kind: 'not_literal' };

function literalNumber(n: Ast | undefined): number | null {
  if (!n) return null;
  if (n.type === 'number' || n.type === 'bigint') {
    const v = Number(n.value);
    return Number.isFinite(v) && Number.isInteger(v) ? v : null;
  }
  return null;
}

/** Enforce LIMIT <= max on the outermost query (the tail member of a compound). */
export function enforceLimit(ast: Ast, max: number): LimitOutcome {
  let last = ast;
  while (last._next) last = last._next;
  const lim = last.limit;
  const num = (v: number): Ast => ({ type: 'number', value: v });
  if (!lim || !Array.isArray(lim.value) || lim.value.length === 0) {
    last.limit = { seperator: '', value: [num(max)] };
    return { kind: 'added', max };
  }
  // 'LIMIT a, b' means offset a, count b; otherwise the count comes first.
  const idx = lim.seperator === ',' ? 1 : 0;
  const v = literalNumber(lim.value[idx]);
  if (v === null) return { kind: 'not_literal' };
  if (v < 0 || v > max) {
    lim.value[idx] = num(max);
    return { kind: 'clamped', from: v, max };
  }
  return { kind: 'unchanged' };
}
