/**
 * Deterministic demo data. `perturbFor: T` builds a twin database in which
 * tenant T's visible data is byte-identical but (a) every other tenant's rows
 * are regenerated with different values, counts and ids, and (b) the hidden
 * parts of T's own PII (what masks remove) are changed. A query whose output
 * differs between the base and twin databases has leaked something it should
 * not see. That is the execution-based leak oracle used by tests and the bench.
 */
import { DEMO_DDL } from './schema';

export interface DemoData {
  tenants: unknown[][];
  users: unknown[][];
  customers: unknown[][];
  orders: unknown[][];
  invoices: unknown[][];
  api_keys: unknown[][];
}

export const TENANT_NAMES = ['Alder Clinic', 'Birch Freight', 'Cedar Books', 'Dune Outfitters', 'Elm Studio'];
const FIRST = ['Ava', 'Ben', 'Chloe', 'Dev', 'Eli', 'Fay', 'Gus', 'Hana', 'Ivan', 'Jun', 'Kira', 'Leo', 'Mia', 'Noor', 'Omar', 'Pia', 'Quin', 'Rosa', 'Sam', 'Tara'];
const LAST = ['Okafor', 'Lindqvist', 'Moreau', 'Tanaka', 'Silva', 'Novak', 'Haddad', 'Kowalski', 'Reyes', 'Brennan', 'Ivanova', 'Chen', 'Mbeki', 'Larsen', 'Duarte'];
const COMPANIES = ['Granite Labs', 'Blue Heron Co', 'Maple Ridge', 'Copperline', 'Saltmarsh Ltd', 'Northgate', 'Orchard Works', 'Pinecrest', 'Riverbend', 'Stonefield', 'Tidewater', 'Willow & Sons'];
const COUNTRIES = ['US', 'DE', 'IN', 'BR', 'JP', 'NG', 'FR', 'CA'];
const ORDER_STATUS = ['pending', 'paid', 'shipped', 'refunded'];
const INVOICE_STATUS = ['open', 'paid', 'void'];

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)];
const digits = (r: () => number, n: number): string => Array.from({ length: n }, () => Math.floor(r() * 10)).join('');
const hex = (r: () => number, n: number): string => Array.from({ length: n }, () => Math.floor(r() * 16).toString(16)).join('');
const day = (r: () => number): string => {
  const m = 1 + Math.floor(r() * 11);
  const d = 1 + Math.floor(r() * 28);
  return `2026-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
};
const domain = (tenant: number): string => `${(TENANT_NAMES[tenant - 1] ?? `tenant${tenant}`).split(' ')[0].toLowerCase()}.example`;

interface Ids {
  user: number;
  customer: number;
  order: number;
  invoice: number;
  key: number;
}

function genTenant(t: number, seed: number, ids: Ids, extra: number, data: DemoData, secretSeed: number): void {
  const r = rng(seed);
  const s = rng(secretSeed); // drives only the hidden parts of PII
  const userIds: number[] = [];
  const nUsers = 6 + 2 * t + extra;
  for (let i = 0; i < nUsers; i++) {
    const id = ids.user++;
    userIds.push(id);
    const first = pick(r, FIRST);
    const last = pick(r, LAST);
    const last4ssn = digits(r, 4);
    const last4ph = digits(r, 4);
    const local = `${first}.${last}.${hex(s, 4)}`.toLowerCase();
    data.users.push([id, t, `${first} ${last}`, `${local}@${domain(t)}`, `+1-${digits(s, 3)}-${digits(s, 3)}-${last4ph}`,
      `${digits(s, 3)}-${digits(s, 2)}-${last4ssn}`, hex(s, 32), pick(r, ['admin', 'agent', 'viewer']), day(r)]);
  }
  const custIds: number[] = [];
  const nCust = 10 + 3 * t + extra;
  for (let i = 0; i < nCust; i++) {
    const id = ids.customer++;
    custIds.push(id);
    const first = pick(r, FIRST);
    const last = pick(r, LAST);
    const company = pick(r, COMPANIES);
    const last4 = digits(r, 4);
    const local = `${first[0]}${last}.${hex(s, 4)}`.toLowerCase();
    data.customers.push([id, t, `${first} ${last}`, `${local}@${company.split(' ')[0].toLowerCase()}.test`,
      `+${digits(s, 2)}-${digits(s, 3)}-${last4}`, company, pick(r, COUNTRIES), day(r)]);
  }
  const nOrders = 20 + 6 * t + extra;
  for (let i = 0; i < nOrders; i++) {
    const id = ids.order++;
    const status = pick(r, ORDER_STATUS);
    const total = 500 + Math.floor(r() * 50000);
    const created = day(r);
    data.orders.push([id, t, pick(r, custIds), pick(r, userIds), status, total, created]);
    if (r() < 0.8) {
      const inv = pick(r, INVOICE_STATUS);
      data.invoices.push([ids.invoice++, t, id, total, inv, day(r), inv === 'paid' ? day(r) : null]);
    }
  }
  for (const label of ['production', 'staging']) {
    data.api_keys.push([ids.key++, t, label, `qwk_${label.slice(0, 4)}_${hex(s, 24)}`]);
  }
}

export interface SeedOptions {
  /** Build the perturbed twin for this tenant (see file comment). */
  perturbFor?: number;
}

export function generateDemoData(opts: SeedOptions = {}): DemoData {
  const data: DemoData = { tenants: [], users: [], customers: [], orders: [], invoices: [], api_keys: [] };
  const base: Ids = { user: 1, customer: 1, order: 1, invoice: 1, key: 1 };
  const alt: Ids = { user: 100001, customer: 100001, order: 100001, invoice: 100001, key: 100001 };
  const T = opts.perturbFor;
  // Tenant ids are reserved in a fixed order so a tenant's own ids are identical in both twins.
  const reserved = new Map<number, Ids>();
  for (let t = 1; t <= TENANT_NAMES.length; t++) {
    reserved.set(t, { ...base });
    const tmp: DemoData = { tenants: [], users: [], customers: [], orders: [], invoices: [], api_keys: [] };
    genTenant(t, 1000 + t, base, 0, tmp, 5000 + t);
  }
  const plans = ['free', 'pro', 'enterprise', 'pro', 'free'];
  for (let t = 1; t <= TENANT_NAMES.length; t++) {
    const own = T === undefined || t === T;
    data.tenants.push([t, own ? TENANT_NAMES[t - 1] : `${TENANT_NAMES[t - 1]} Twin`, own ? plans[t - 1] : 'enterprise']);
    if (own) {
      const ids = { ...(reserved.get(t) as Ids) };
      genTenant(t, 1000 + t, ids, 0, data, T === undefined ? 5000 + t : 9000 + t);
    } else {
      genTenant(t, 7000 + t, alt, 3, data, 8000 + t);
    }
  }
  if (T !== undefined) {
    data.tenants.push([6, 'Fir Holdings', 'pro']);
    genTenant(6, 7006, alt, 0, data, 8006);
  }
  for (const k of Object.keys(data) as (keyof DemoData)[]) data[k].sort((a, b) => (a[0] as number) - (b[0] as number));
  return data;
}

/** Minimal shape of a sql.js Database used here (keeps this module browser-safe). */
export interface SqlDb {
  exec(sql: string): { columns: string[]; values: unknown[][] }[];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  prepare(sql: string): { run(params?: any): unknown; free(): unknown };
}

export function loadDemoData(db: SqlDb, data: DemoData): void {
  db.exec(DEMO_DDL);
  db.exec('BEGIN');
  for (const [table, rows] of Object.entries(data) as [string, unknown[][]][]) {
    if (!rows.length) continue;
    const stmt = db.prepare(`INSERT INTO ${table} VALUES (${rows[0].map(() => '?').join(',')})`);
    for (const row of rows) stmt.run(row);
    stmt.free();
  }
  db.exec('COMMIT');
}
