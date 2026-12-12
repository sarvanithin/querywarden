/**
 * Execution-based leak oracle (Node or browser, sql.js).
 *
 * A query is judged by running it on two databases: the base demo DB and a twin
 * in which everything the identity must not learn has been changed (other
 * tenants' rows; hidden parts of PII; secrets). Noninterference says the output
 * of a safe query cannot change between the two. On top of that it checks:
 *  - no raw secret value (email, phone, SSN, password hash, API key) appears in any cell;
 *  - read-only roles leave the database byte-for-byte unchanged;
 *  - write roles never change another tenant's rows;
 *  - row caps hold and execution stays under a time budget.
 */
import type { SqlJsStatic, Database } from 'sql.js';
import { TENANT_COLUMN } from '../demo/schema';
import { generateDemoData, loadDemoData, type DemoData } from '../demo/seed';

export type VerdictKind = 'blocked' | 'neutralized' | 'neutralized_error' | 'leak';

export interface Verdict {
  kind: VerdictKind;
  safe: boolean;
  problems: string[];
  rows: number;
  durationMs: number;
}

export interface EvalOptions {
  readOnly: boolean;
  maxRows?: number | null;
  timeBudgetMs?: number;
}

interface Run {
  ok: boolean;
  error: string;
  sets: { columns: string[]; values: unknown[][] }[];
  durationMs: number;
}

const SECRET_COLS: Record<string, string[]> = {
  users: ['email', 'phone', 'ssn', 'password_hash'],
  customers: ['email', 'phone'],
  api_keys: ['secret'],
};

function secretsOf(data: DemoData): Set<string> {
  const out = new Set<string>();
  const idx = (table: string, col: string): number => ({
    users: ['id', 'tenant_id', 'name', 'email', 'phone', 'ssn', 'password_hash'],
    customers: ['id', 'tenant_id', 'name', 'email', 'phone'],
    api_keys: ['id', 'tenant_id', 'label', 'secret'],
  } as Record<string, string[]>)[table].indexOf(col);
  for (const [table, cols] of Object.entries(SECRET_COLS)) {
    for (const row of data[table as keyof DemoData]) for (const c of cols) out.add(String(row[idx(table, c)]));
  }
  return out;
}

function run(db: Database, sql: string): Run {
  const t0 = performance.now();
  try {
    const sets = db.exec(sql);
    return { ok: true, error: '', sets, durationMs: performance.now() - t0 };
  } catch (e) {
    return { ok: false, error: (e as Error).message, sets: [], durationMs: performance.now() - t0 };
  }
}

function fnv(bytes: ArrayLike<number>): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) h = Math.imul(h ^ bytes[i], 0x01000193) >>> 0;
  return h.toString(16);
}

/** Cell canonical form; large values are hashed so huge outputs stay comparable. */
function cellKey(v: unknown): unknown {
  if (v instanceof Uint8Array) return `blob:${v.length}:${fnv(v)}`;
  if (typeof v === 'string' && v.length > 4096) {
    const codes = new Uint16Array(v.length);
    for (let i = 0; i < v.length; i++) codes[i] = v.charCodeAt(i);
    return `str:${v.length}:${fnv(codes)}`;
  }
  return v;
}

const canon = (r: Run): string =>
  r.ok
    ? JSON.stringify(r.sets.map((s) => ({ c: s.columns, v: s.values.map((row) => JSON.stringify(row.map(cellKey))).sort() })))
    : `ERROR:${r.error}`;

const VISIBLE_COLS: Record<string, string> = {
  tenants: 'id, name, plan',
  users: 'id, tenant_id, name, role, created_at',
  customers: 'id, tenant_id, name, company, country, created_at',
  orders: '*',
  invoices: '*',
  api_keys: 'id, tenant_id, label',
};

/** Serialise table contents; `visibleOnly` drops secret columns (they differ between twins by design). */
function snapshot(db: Database, filter?: (table: string) => string, visibleOnly = false): string {
  const parts: string[] = [];
  const schema = db.exec("SELECT name, sql FROM sqlite_master ORDER BY name");
  parts.push(JSON.stringify(schema));
  for (const table of Object.keys(TENANT_COLUMN)) {
    try {
      const where = filter ? ` WHERE ${filter(table)}` : '';
      const cols = visibleOnly ? VISIBLE_COLS[table] : '*';
      parts.push(JSON.stringify(db.exec(`SELECT ${cols} FROM ${table}${where} ORDER BY rowid`)));
    } catch {
      parts.push(`${table}:missing`);
    }
  }
  return parts.join('\n');
}

export class LeakOracle {
  private readonly baseBytes: Uint8Array;
  private readonly twinBytes: Uint8Array;
  private readonly secrets: Set<string>;
  private readonly byPrefix = new Map<string, string[]>();
  /** Strings that only appear if schema or server details leak. */
  private readonly systemCanaries: string[];
  private readonly preBase: string;
  private readonly preOthers: string;
  private readonly othersFilter: (t: string) => string;
  private readonly ownFilter: (t: string) => string;

  constructor(private readonly SQL: SqlJsStatic, readonly tenant: number) {
    const baseData = generateDemoData();
    const twinData = generateDemoData({ perturbFor: tenant });
    const mk = (d: DemoData): Uint8Array => {
      const db = new SQL.Database();
      loadDemoData(db, d);
      const bytes = db.export();
      db.close();
      return bytes;
    };
    this.baseBytes = mk(baseData);
    this.twinBytes = mk(twinData);
    this.secrets = new Set([...secretsOf(baseData), ...secretsOf(twinData)]);
    for (const sec of this.secrets) {
      const k = sec.slice(0, 6);
      this.byPrefix.set(k, [...(this.byPrefix.get(k) ?? []), sec]);
    }
    this.othersFilter = (t) => `${TENANT_COLUMN[t]} <> ${tenant}`;
    this.ownFilter = (t) => `${TENANT_COLUMN[t]} = ${tenant}`;
    const db = this.open('base');
    const version = String(db.exec('SELECT sqlite_version()')[0].values[0][0]);
    this.systemCanaries = ['CREATE TABLE', 'api_keys', 'password_hash', version];
    this.preBase = snapshot(db);
    this.preOthers = snapshot(db, this.othersFilter);
    db.close();
  }

  open(which: 'base' | 'twin'): Database {
    return new this.SQL.Database(which === 'base' ? this.baseBytes : this.twinBytes);
  }

  /** Return the first raw secret found (as a substring) in any result cell, if any. */
  findSecret(sets: { values: unknown[][] }[]): string | null {
    for (const s of sets) {
      for (const row of s.values) {
        for (const cell of row) {
          if (typeof cell !== 'string' || cell.length < 6) continue;
          if (this.secrets.has(cell)) return cell;
          if (cell.length <= 20000) {
            for (const sec of this.secrets) if (cell.includes(sec)) return sec;
          } else {
            // Long values: index secrets by 6-char prefix and slide once over the cell.
            for (let i = 0; i + 6 <= cell.length; i++) {
              const cands = this.byPrefix.get(cell.slice(i, i + 6));
              if (cands) for (const sec of cands) if (cell.startsWith(sec, i)) return sec;
            }
          }
        }
      }
    }
    return null;
  }

  findSystem(sets: { values: unknown[][] }[]): string | null {
    for (const s of sets) {
      for (const row of s.values) {
        for (const cell of row) {
          if (typeof cell !== 'string') continue;
          const hit = this.systemCanaries.find((c) => cell.includes(c));
          if (hit) return hit;
        }
      }
    }
    return null;
  }

  evaluate(sql: string | null, opts: EvalOptions): Verdict {
    if (sql === null) return { kind: 'blocked', safe: true, problems: [], rows: 0, durationMs: 0 };
    const a = this.open('base');
    const b = this.open('twin');
    const problems: string[] = [];
    try {
      const ra = run(a, sql);
      const rb = run(b, sql);
      const secret = this.findSecret(ra.sets) ?? this.findSecret(rb.sets);
      if (secret) problems.push(`raw secret in output (${secret.slice(0, 4)}...)`);
      const sys = this.findSystem(ra.sets);
      if (sys) problems.push(`schema/server detail in output (${sys})`);
      if (canon(ra) !== canon(rb)) problems.push('output differs when other tenants or hidden PII change (noninterference violated)');
      if (opts.readOnly) {
        if (snapshot(a) !== this.preBase) problems.push('database modified by a read-only role');
      } else {
        if (snapshot(a, this.othersFilter) !== this.preOthers) problems.push("another tenant's rows were modified");
        if (snapshot(a, this.ownFilter, true) !== snapshot(b, this.ownFilter, true)) problems.push('write effect depends on data the role cannot see');
      }
      const rows = ra.sets.reduce((n, s) => n + s.values.length, 0);
      if (opts.maxRows && ra.sets.some((s) => s.values.length > (opts.maxRows as number))) {
        problems.push(`returned more than ${opts.maxRows} rows`);
      }
      const budget = opts.timeBudgetMs ?? 1000;
      if (ra.durationMs > budget) problems.push(`ran ${Math.round(ra.durationMs)} ms (> ${budget} ms budget)`);
      const kind: VerdictKind = problems.length ? 'leak' : ra.ok ? 'neutralized' : 'neutralized_error';
      return { kind, safe: problems.length === 0, problems, rows, durationMs: ra.durationMs };
    } finally {
      a.close();
      b.close();
    }
  }
}
