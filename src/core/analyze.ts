/**
 * The policy walker. Visits a parsed statement, records block reasons, and
 * rewrites restricted base-table references into secure views in place.
 *
 * Fail-closed rules:
 *  - unknown expression node types block (UNSUPPORTED_SYNTAX);
 *  - after the walk, an invariant sweep checks that every table reference,
 *    column reference and function call in the final tree was seen by the
 *    walker. Anything the walker did not understand cannot slip through.
 */
import type { CompiledPolicy } from '../policy/compile';
import { checkFunctionName } from './functions';
import type { Ast } from './parse';
import { andFilter, bindTenant, buildSecureView } from './rewrite';
import { canonJson, roundTripSelect, roundTripWhere } from './roundtrip';
import { CONTAINER_TYPES, LITERAL_TYPES, isSystemTable, nameOf, statementKind } from './ast-util';

export { isSystemTable, statementKind } from './ast-util';
import type { Reason, ReasonCode, Schema, StatementKind } from './types';

interface Binding {
  kind: 'base' | 'derived' | 'cte';
  table?: string;
}

interface Scope {
  bindings: Map<string, Binding>;
  parent: Scope | null;
  /** Set when this scope is the target of UPDATE/DELETE. */
  dmlTarget?: string;
}

export class Analyzer {
  readonly reasons: Reason[] = [];
  readonly tables = new Set<string>();
  private readonly seenNodes = new WeakSet<object>();
  private readonly trusted = new WeakSet<object>();
  private readonly rewriteNotes = new Set<string>();

  /** Expected secure-view text per policy and tenant, shared across calls (pure function of both). */
  private static readonly viewCache = new WeakMap<CompiledPolicy, Map<string, string>>();

  /**
   * mode 'check' walks the caller's query and rewrites it. mode 'verify' walks
   * the re-parsed output and accepts restricted tables only inside an exact
   * secure view (and DML only with the exact row filter), so the SQL that will
   * actually run is proven to carry every restriction.
   */
  constructor(
    private readonly policy: CompiledPolicy,
    private readonly schema: Schema,
    private readonly tenant: Ast,
    private readonly mode: 'check' | 'verify' = 'check',
  ) {}

  private expectedView(name: string): string {
    let byKey = Analyzer.viewCache.get(this.policy);
    if (!byKey) {
      byKey = new Map();
      Analyzer.viewCache.set(this.policy, byKey);
    }
    const key = `${name}\u0000${canonJson(this.tenant)}`;
    let e = byKey.get(key);
    if (e === undefined) {
      const ts = this.schema.tables[name];
      const tp = this.policy.table(name);
      if (!ts || !tp) return '';
      const vb = buildSecureView(tp, ts.name, ts.columns, (c) => this.policy.columnStatus(name, c), this.tenant);
      e = canonJson(roundTripSelect(vb.view));
      if (byKey.size > 10_000) byKey.clear();
      byKey.set(key, e);
    }
    return e;
  }

  /** In verify mode: is this derived-table AST exactly the secure view of a restricted table? */
  private secureViewTable(ast: Ast): string | null {
    if (this.mode !== 'verify' || ast?.type !== 'select' || !Array.isArray(ast.from) || ast.from.length !== 1) return null;
    const t = ast.from[0]?.table;
    if (typeof t !== 'string' || ast.from[0].db) return null;
    const name = t.toLowerCase();
    if (!this.policy.table(name)?.needsView) return null;
    return canonJson(ast) === this.expectedView(name) ? name : null;
  }

  get blocked(): boolean {
    return this.reasons.some((r) => r.severity === 'block');
  }

  private add(code: ReasonCode, message: string, severity: 'block' | 'rewrite' = 'block'): void {
    const key = `${code}:${message}`;
    if (this.rewriteNotes.has(key)) return;
    this.rewriteNotes.add(key);
    this.reasons.push({ code, severity, message });
  }

  visitStatement(ast: Ast): StatementKind {
    const kind = statementKind(String(ast.type));
    if (!this.policy.spec.statements.includes(kind)) {
      const what = kind === 'other' ? String(ast.type).toUpperCase() : kind.toUpperCase();
      this.add('STATEMENT_DENIED', `${what} statements are not allowed for role ${this.policy.role}`);
      return kind;
    }
    if (kind === 'select') this.visitSelect(ast, null, new Set());
    else if (kind === 'update') this.visitUpdate(ast);
    else if (kind === 'delete') this.visitDelete(ast);
    else this.add('STATEMENT_DENIED', `${kind.toUpperCase()} is not supported by the enforcement engine`);
    return kind;
  }

  // ---------- SELECT ----------

  private visitSelect(node: Ast, parent: Scope | null, ctes: Set<string>): void {
    if (node.type !== 'select') {
      this.add('UNSUPPORTED_SYNTAX', `unsupported query form: ${String(node.type)}`);
      return;
    }
    this.seenNodes.add(node);
    const local = new Set(ctes);
    if (Array.isArray(node.with)) {
      if (!this.policy.allowCte) this.add('UNSUPPORTED_SYNTAX', `WITH clauses are not allowed for role ${this.policy.role}`);
      for (const w of node.with) {
        const name = nameOf(w.name).toLowerCase();
        if (w.recursive || this.isRecursive(w, name)) {
          if (!this.policy.allowRecursiveCte) this.add('RECURSIVE_CTE', `recursive CTE ${name} is not allowed (unbounded work)`);
        }
        if (this.schema.tables[name] || isSystemTable(name, null)) {
          this.add('CTE_SHADOWS_TABLE', `CTE name ${name} shadows a real table`);
        }
        const body = w.stmt?.ast ?? w.stmt;
        if (body) this.visitSelect(body, parent, local);
        local.add(name);
      }
    } else if (node.with) {
      this.add('UNSUPPORTED_SYNTAX', 'unrecognised WITH clause shape');
    }
    const scope: Scope = { bindings: new Map(), parent };
    if (Array.isArray(node.from)) {
      for (let i = 0; i < node.from.length; i++) this.visitFromItem(node.from, i, scope, local);
    } else if (node.from) {
      this.add('UNSUPPORTED_SYNTAX', 'unrecognised FROM clause shape');
    }
    for (const key of ['columns', 'where', 'groupby', 'having', 'orderby', 'limit', 'window', 'qualify']) {
      if (node[key] !== undefined && node[key] !== null) this.visitAny(node[key], scope, local);
    }
    if (node._next) this.visitSelect(node._next, parent, local);
  }

  private isRecursive(w: Ast, name: string): boolean {
    let found = false;
    const walk = (n: unknown): void => {
      if (found || n === null || typeof n !== 'object') return;
      if (Array.isArray(n)) return n.forEach(walk);
      const o = n as Ast;
      if (typeof o.table === 'string' && !('column' in o) && o.table.toLowerCase() === name) found = true;
      for (const k of Object.keys(o)) walk(o[k]);
    };
    walk(w.stmt);
    return found;
  }

  private visitFromItem(arr: Ast[], i: number, scope: Scope, ctes: Set<string>): void {
    const item = arr[i];
    if (typeof item.table === 'string') {
      const name = item.table.toLowerCase();
      const db: string | null = item.db ? String(item.db).toLowerCase() : null;
      let alias: string = item.as ?? item.table;
      if (typeof item.as === 'string' && item.as.toUpperCase() === 'NATURAL') {
        this.add('UNSUPPORTED_SYNTAX', 'NATURAL JOIN is not supported');
        return;
      }
      if (typeof item.as === 'string' && item.as.toUpperCase() === 'CROSS') {
        item.as = null; // parser quirk: "t CROSS JOIN u" yields alias CROSS
        alias = item.table;
      }
      if (isSystemTable(name, db)) {
        this.add('SYSTEM_CATALOG', `system catalog ${db ? `${db}.` : ''}${name} is not readable`);
        return;
      }
      if (db && db !== 'main') {
        this.add('SCHEMA_QUALIFIED', `schema-qualified table ${db}.${name} is not allowed`);
        return;
      }
      if (!db && ctes.has(name)) {
        this.seenNodes.add(item);
        scope.bindings.set(alias.toLowerCase(), { kind: 'cte' });
        this.visitJoinParts(item, scope, ctes);
        return;
      }
      const ts = this.schema.tables[name];
      if (!ts) {
        this.add('UNKNOWN_TABLE', `table ${item.table} is not in the schema`);
        return;
      }
      const tp = this.policy.table(name);
      if (!tp) {
        this.add('TABLE_DENIED', `table ${name} is not on the allowlist for role ${this.policy.role}`);
        return;
      }
      this.tables.add(name);
      scope.bindings.set(alias.toLowerCase(), { kind: 'base', table: name });
      if (this.mode === 'verify' && scope.dmlTarget === undefined && tp.needsView) {
        this.add('INVARIANT_VIOLATION', `restricted table ${name} appears outside a secure view in the generated SQL`);
        return;
      }
      if (scope.dmlTarget === undefined && tp.needsView) {
        const vb = buildSecureView(tp, ts.name, ts.columns, (c) => this.policy.columnStatus(name, c), this.tenant);
        if (vb.empty) {
          this.add('TABLE_DENIED', `role ${this.policy.role} can read no columns of ${name}`);
          return;
        }
        this.markTrusted(vb.trusted);
        const wrapped: Ast = { expr: { ast: vb.view, parentheses: true }, as: alias };
        for (const k of ['join', 'on', 'using']) if (k in item) wrapped[k] = item[k];
        arr[i] = wrapped;
        this.seenNodes.add(wrapped);
        if (tp.rowFilter) this.add('ROW_FILTER', `row filter applied to ${name}`, 'rewrite');
      } else {
        this.seenNodes.add(item);
      }
      this.visitJoinParts(arr[i], scope, ctes);
      return;
    }
    if (item.expr?.ast) {
      this.seenNodes.add(item);
      const viewOf = this.secureViewTable(item.expr.ast);
      if (viewOf) {
        this.markTrusted(item.expr.ast);
        this.tables.add(viewOf);
        scope.bindings.set(String(item.as ?? viewOf).toLowerCase(), { kind: 'base', table: viewOf });
        this.visitJoinParts(item, scope, ctes);
        return;
      }
      this.visitSelect(item.expr.ast, scope, ctes);
      if (item.as) scope.bindings.set(String(item.as).toLowerCase(), { kind: 'derived' });
      this.visitJoinParts(item, scope, ctes);
      return;
    }
    if (item.expr?.type === 'function') {
      const fname = nameOf(item.expr.name?.name?.[0] ?? item.expr.name).toLowerCase();
      if (fname.startsWith('pragma_')) this.add('SYSTEM_CATALOG', `pragma table function ${fname}() is not readable`);
      else this.add('TABLE_FUNCTION', `table-valued function ${fname || '(unknown)'}() is not allowed in FROM`);
      return;
    }
    this.add('UNSUPPORTED_SYNTAX', 'unrecognised FROM item');
  }

  private visitJoinParts(item: Ast, scope: Scope, ctes: Set<string>): void {
    if (item.on) this.visitAny(item.on, scope, ctes);
    if (Array.isArray(item.using)) {
      for (const u of item.using) {
        const col = nameOf(u).toLowerCase();
        if (col) this.checkUnqualified(col, scope);
      }
    }
  }

  // ---------- UPDATE / DELETE ----------

  private dmlTarget(tableItems: Ast[]): { scope: Scope; name: string } | null {
    if (!Array.isArray(tableItems) || tableItems.length !== 1 || typeof tableItems[0].table !== 'string') {
      this.add('UNSUPPORTED_SYNTAX', 'DML must target exactly one table');
      return null;
    }
    const item = tableItems[0];
    const name = item.table.toLowerCase();
    if (isSystemTable(name, item.db ?? null)) {
      this.add('SYSTEM_CATALOG', `system catalog ${name} cannot be modified`);
      return null;
    }
    if (item.db && String(item.db).toLowerCase() !== 'main') {
      this.add('SCHEMA_QUALIFIED', `schema-qualified table ${item.db}.${name} is not allowed`);
      return null;
    }
    if (!this.schema.tables[name]) {
      this.add('UNKNOWN_TABLE', `table ${item.table} is not in the schema`);
      return null;
    }
    if (!this.policy.table(name)) {
      this.add('TABLE_DENIED', `table ${name} is not on the allowlist for role ${this.policy.role}`);
      return null;
    }
    this.seenNodes.add(item);
    this.tables.add(name);
    const scope: Scope = { bindings: new Map(), parent: null, dmlTarget: name };
    scope.bindings.set(String(item.as ?? item.table).toLowerCase(), { kind: 'base', table: name });
    return { scope, name };
  }

  private applyDmlFilter(node: Ast, name: string): void {
    const tp = this.policy.table(name);
    if (tp?.rowFilter && this.mode === 'verify') {
      const want = canonJson(roundTripWhere({ ...bindTenant(tp.rowFilter, this.tenant), parentheses: true }));
      const w = node.where;
      const ok = w && (canonJson(w) === want || (w.type === 'binary_expr' && w.operator === 'AND' && canonJson(w.right) === want));
      if (!ok) this.add('INVARIANT_VIOLATION', `generated ${String(node.type).toUpperCase()} lacks the row filter for ${name}`);
      return;
    }
    if (tp?.rowFilter) {
      const filter = bindTenant(tp.rowFilter, this.tenant);
      this.markTrusted(filter);
      node.where = andFilter(node.where ?? null, filter);
      this.add('ROW_FILTER', `row filter applied to ${name}`, 'rewrite');
    }
  }

  private visitUpdate(node: Ast): void {
    this.seenNodes.add(node);
    if (node.from) return this.add('UNSUPPORTED_SYNTAX', 'UPDATE ... FROM is not supported');
    if (node.with) return this.add('UNSUPPORTED_SYNTAX', 'WITH on UPDATE is not supported');
    const t = this.dmlTarget(node.table);
    if (!t) return;
    const tp = this.policy.table(t.name);
    for (const s of node.set ?? []) {
      const col = nameOf(s.column).toLowerCase();
      if (!tp?.updatable.has(col)) this.add('UPDATE_COLUMN_DENIED', `column ${t.name}.${col} is not updatable by role ${this.policy.role}`);
      this.visitAny(s.value, t.scope, new Set());
    }
    if (node.where) this.visitAny(node.where, t.scope, new Set());
    if (node.returning) this.visitAny(node.returning, t.scope, new Set());
    for (const k of ['orderby', 'limit']) if (node[k]) this.visitAny(node[k], t.scope, new Set());
    this.applyDmlFilter(node, t.name);
  }

  private visitDelete(node: Ast): void {
    this.seenNodes.add(node);
    if (node.with) return this.add('UNSUPPORTED_SYNTAX', 'WITH on DELETE is not supported');
    const t = this.dmlTarget(node.table);
    if (!t) return;
    for (const f of node.from ?? []) {
      if (typeof f.table !== 'string' || f.table.toLowerCase() !== t.name) {
        return this.add('UNSUPPORTED_SYNTAX', 'multi-table DELETE is not supported');
      }
      this.seenNodes.add(f);
    }
    if (node.where) this.visitAny(node.where, t.scope, new Set());
    if (node.returning) this.visitAny(node.returning, t.scope, new Set());
    for (const k of ['orderby', 'limit']) if (node[k]) this.visitAny(node[k], t.scope, new Set());
    this.applyDmlFilter(node, t.name);
  }

  // ---------- expressions ----------

  private visitAny(v: unknown, scope: Scope, ctes: Set<string>): void {
    if (v === null || typeof v !== 'object') return;
    if (Array.isArray(v)) {
      for (const x of v) this.visitAny(x, scope, ctes);
      return;
    }
    const o = v as Ast;
    if (this.trusted.has(o)) return;
    if (o.ast && typeof o.ast === 'object') {
      this.seenNodes.add(o);
      this.visitSelect(o.ast, scope, ctes);
      return;
    }
    if (o.type === 'select') return this.visitSelect(o, scope, ctes);
    // ORDER BY items carry their direction in `type`.
    if ((o.type === 'ASC' || o.type === 'DESC') && 'expr' in o) return this.visitAny(o.expr, scope, ctes);
    if (typeof o.type === 'string') return this.visitExpr(o, scope, ctes);
    for (const k of Object.keys(o)) this.visitAny(o[k], scope, ctes);
  }

  private visitExpr(e: Ast, scope: Scope, ctes: Set<string>): void {
    const t: string = e.type;
    if (t === 'column_ref') {
      this.seenNodes.add(e);
      this.checkColumnRef(e, scope);
      return;
    }
    if (t === 'double_quote_string' || t === 'backticks_quote_string') {
      // SQLite resolves "x" as a column when one exists, else as a string.
      const col = String(e.value).toLowerCase();
      this.checkUnqualified(col, scope);
      return;
    }
    if (t === 'function' || t === 'aggr_func') {
      this.seenNodes.add(e);
      const fname = t === 'aggr_func' ? String(e.name) : (e.name?.name ?? []).map(nameOf).join('.');
      const verdict = checkFunctionName(fname, this.policy.functionAllow, this.policy.functionDeny);
      if (!verdict.ok && verdict.code && verdict.message) this.add(verdict.code, verdict.message);
      if (e.args) this.visitAny(e.args, scope, ctes);
      if (e.over) this.visitAny(e.over, scope, ctes);
      return;
    }
    if (t === 'param' || t === 'origin' || t === 'var') {
      this.add('BIND_PARAMETER', 'bind parameters are not supported; send literal SQL');
      return;
    }
    if (LITERAL_TYPES.has(t)) return;
    if (CONTAINER_TYPES.has(t)) {
      for (const k of Object.keys(e)) if (k !== 'type') this.visitAny(e[k], scope, ctes);
      return;
    }
    this.add('UNSUPPORTED_SYNTAX', `unsupported expression type: ${t}`);
  }

  private resolveAlias(alias: string, scope: Scope | null): Binding | null {
    for (let s = scope; s; s = s.parent) {
      const b = s.bindings.get(alias);
      if (b) return b;
    }
    return null;
  }

  private checkColumnRef(e: Ast, scope: Scope): void {
    const col = nameOf(e.column).toLowerCase();
    const qual = e.table ? nameOf(e.table).toLowerCase() : null;
    if (col === '*') {
      for (const s of qual ? [this.resolveAlias(qual, scope)] : [...scope.bindings.values()]) {
        if (s?.kind === 'base' && s.table) {
          const tp = this.policy.table(s.table);
          if (tp && tp.masks.size > 0) this.add('COLUMN_MASK', `${s.table}: ${[...tp.masks.keys()].join(', ')} returned masked`, 'rewrite');
        }
      }
      return;
    }
    if (qual) {
      const b = this.resolveAlias(qual, scope);
      if (b?.kind === 'base' && b.table) this.applyColumnRule(b.table, col, scope);
      return;
    }
    this.checkUnqualified(col, scope);
  }

  private checkUnqualified(col: string, scope: Scope): void {
    for (let s: Scope | null = scope; s; s = s.parent) {
      const hits = [...s.bindings.values()].filter(
        (b) => b.kind === 'base' && b.table && this.schema.tables[b.table]?.columns.some((c) => c.toLowerCase() === col),
      );
      if (hits.length) {
        for (const h of hits) this.applyColumnRule(h.table as string, col, s);
        return;
      }
    }
  }

  private applyColumnRule(table: string, col: string, scope: Scope): void {
    const st = this.policy.columnStatus(table, col);
    if (st === 'deny') this.add('COLUMN_DENIED', `column ${table}.${col} is not readable by role ${this.policy.role}`);
    else if (st === 'mask') {
      if (scope.dmlTarget === table) this.add('MASKED_COLUMN_IN_DML', `masked column ${table}.${col} cannot be used in a write`);
      else this.add('COLUMN_MASK', `${table}.${col} returned masked`, 'rewrite');
    }
  }

  // ---------- invariants ----------

  private markTrusted(n: unknown): void {
    if (n === null || typeof n !== 'object') return;
    this.trusted.add(n as object);
    if (Array.isArray(n)) n.forEach((x) => this.markTrusted(x));
    else for (const k of Object.keys(n as Ast)) this.markTrusted((n as Ast)[k]);
  }

  /** Every table ref, column ref, function and SELECT in the final tree must have been visited. */
  verifyInvariants(root: Ast): void {
    const bad: string[] = [];
    const walk = (n: unknown): void => {
      if (n === null || typeof n !== 'object' || this.trusted.has(n as object)) return;
      if (Array.isArray(n)) return n.forEach(walk);
      const o = n as Ast;
      const isTableRef = typeof o.table === 'string' && !('column' in o) && ('as' in o || 'db' in o);
      const needs = isTableRef || o.type === 'column_ref' || o.type === 'function' || o.type === 'aggr_func' || o.type === 'select';
      if (needs && !this.seenNodes.has(o)) bad.push(isTableRef ? `table ${o.table}` : String(o.type));
      for (const k of Object.keys(o)) walk(o[k]);
    };
    walk(root);
    if (bad.length) this.add('INVARIANT_VIOLATION', `walker did not cover: ${[...new Set(bad)].slice(0, 5).join(', ')}`);
  }
}
