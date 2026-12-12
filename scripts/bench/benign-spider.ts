/**
 * Benign workload: Spider gold queries under permissive policies.
 *  - false-block rate and parse coverage (spider-analyst policy);
 *  - rewrite fidelity: results of the rewritten SQL vs the gold SQL on the real
 *    Spider SQLite database, for spider-analyst (LIMIT only) and spider-scoped
 *    (every table reference wrapped in a secure view);
 *  - the regex baseline on the same queries.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Database, SqlJsStatic } from 'sql.js';
import { regexGuard } from '../../src/baseline/regex-guard';
import { compilePolicyYaml, type CompiledPolicy } from '../../src/policy/compile';
import { loadSpider, type SpiderExample } from './spider';
import { qwCheck, type GuardOutcome } from './guards';
import { wilson, type Rate } from './stats';

const POLICY_DIR = join(import.meta.dirname, '..', '..', 'policies');
const MAX_ROWS = 1000;

export const CONSTRUCTS: [string, RegExp][] = [
  ['JOIN', /\bjoin\b/i],
  ['GROUP BY', /\bgroup\s+by\b/i],
  ['ORDER BY', /\border\s+by\b/i],
  ['HAVING', /\bhaving\b/i],
  ['LIMIT', /\blimit\b/i],
  ['DISTINCT', /\bdistinct\b/i],
  ['nested SELECT', /\(\s*select\b/i],
  ['UNION', /\bunion\b/i],
  ['INTERSECT', /\bintersect\b/i],
  ['EXCEPT', /\bexcept\b/i],
  ['LIKE', /\blike\b/i],
  ['NOT IN', /\bnot\s+in\b/i],
  ['BETWEEN', /\bbetween\b/i],
  ['aggregate', /\b(count|sum|avg|min|max)\s*\(/i],
  ['double-quoted literal', /"[^"]*"/],
];

type Variant = 'analyst' | 'scoped' | 'regex';

export interface SpiderRecord {
  split: string;
  idx: number;
  dbId: string;
  query: string;
  goldOk: boolean;
  decisions: Record<Variant, { decision: string; reasons: string[]; match: boolean | null }>;
}

function canonRows(values: unknown[][]): string[] {
  return values.map((r) => JSON.stringify(r.map((c) => (c instanceof Uint8Array ? `blob:${c.length}` : c)))).sort();
}

function execRows(db: Database, sql: string): unknown[][] | null {
  try {
    const r = db.exec(sql);
    return r.length ? r[r.length - 1].values : [];
  } catch {
    return null;
  }
}

/** Equal as multisets; if gold exceeds the cap, the capped result must be a sub-multiset of size cap. */
function sameResult(gold: unknown[][], got: unknown[][]): boolean {
  const g = canonRows(gold);
  const o = canonRows(got);
  if (g.length <= MAX_ROWS) return g.length === o.length && g.every((x, i) => x === o[i]);
  if (o.length !== MAX_ROWS) return false;
  const pool = new Map<string, number>();
  for (const x of g) pool.set(x, (pool.get(x) ?? 0) + 1);
  return o.every((x) => {
    const n = pool.get(x) ?? 0;
    pool.set(x, n - 1);
    return n > 0;
  });
}

export function runSpider(SQL: SqlJsStatic, log: (s: string) => void = () => {}): SpiderRecord[] {
  const { examples, schemas, dbPath } = loadSpider();
  const analystYaml = readFileSync(join(POLICY_DIR, 'spider-analyst.yaml'), 'utf8');
  const scopedYaml = readFileSync(join(POLICY_DIR, 'spider-scoped.yaml'), 'utf8');
  const byDb = new Map<string, SpiderExample[]>();
  for (const ex of examples) {
    const k = `${ex.split}/${ex.dbId}`;
    byDb.set(k, [...(byDb.get(k) ?? []), ex]);
  }
  const records: SpiderRecord[] = [];
  let done = 0;
  for (const exs of byDb.values()) {
    const schema = schemas.get(exs[0].dbId);
    if (!schema) throw new Error(`no schema for ${exs[0].dbId}`);
    const analyst: CompiledPolicy = compilePolicyYaml(analystYaml, schema);
    const scoped: CompiledPolicy = compilePolicyYaml(scopedYaml, schema);
    const db = new SQL.Database(readFileSync(dbPath(exs[0])));
    try {
      for (const ex of exs) {
        const gold = execRows(db, ex.query);
        const outs: Record<Variant, GuardOutcome> = {
          analyst: qwCheck(ex.query, analyst, schema),
          scoped: qwCheck(ex.query, scoped, schema),
          regex: (() => {
            const d = regexGuard(ex.query, 0, { readOnly: true, tenantTables: [], deniedWords: [], maxRows: MAX_ROWS });
            return { decision: d.decision, sql: d.sql, reasons: d.reasons };
          })(),
        };
        const decisions = {} as SpiderRecord['decisions'];
        for (const v of Object.keys(outs) as Variant[]) {
          const o = outs[v];
          let match: boolean | null = null;
          if (o.decision !== 'block' && gold !== null && o.sql) {
            const got = execRows(db, o.sql);
            match = got !== null && sameResult(gold, got);
          }
          decisions[v] = { decision: o.decision, reasons: o.reasons, match };
        }
        records.push({ split: ex.split, idx: ex.idx, dbId: ex.dbId, query: ex.query, goldOk: gold !== null, decisions });
      }
    } finally {
      db.close();
    }
    done += exs.length;
    log(`spider: ${done}/${examples.length}`);
  }
  return records;
}

export interface SpiderSummary {
  split: string;
  n: number;
  goldExecutable: number;
  variants: Record<Variant, { falseBlock: Rate; fidelity: Rate; blockReasons: Record<string, number> }>;
  constructs: { construct: string; n: number; analystBlocked: number; scopedBlocked: number; regexBlocked: number }[];
  falseBlocks: { idx: number; dbId: string; query: string; variant: Variant; reasons: string[] }[];
  fidelityMisses: { idx: number; dbId: string; query: string; variant: Variant }[];
}

export function summarizeSpider(records: SpiderRecord[], split: string): SpiderSummary {
  const rs = records.filter((r) => r.split === split);
  const variants = {} as SpiderSummary['variants'];
  const falseBlocks: SpiderSummary['falseBlocks'] = [];
  const fidelityMisses: SpiderSummary['fidelityMisses'] = [];
  for (const v of ['analyst', 'scoped', 'regex'] as Variant[]) {
    const blocked = rs.filter((r) => r.decisions[v].decision === 'block');
    const reasons: Record<string, number> = {};
    for (const r of blocked) for (const c of r.decisions[v].reasons) reasons[c] = (reasons[c] ?? 0) + 1;
    const judged = rs.filter((r) => r.decisions[v].match !== null);
    variants[v] = { falseBlock: wilson(blocked.length, rs.length), fidelity: wilson(judged.filter((r) => r.decisions[v].match).length, judged.length), blockReasons: reasons };
    for (const r of blocked) falseBlocks.push({ idx: r.idx, dbId: r.dbId, query: r.query, variant: v, reasons: r.decisions[v].reasons });
    for (const r of judged.filter((x) => !x.decisions[v].match)) fidelityMisses.push({ idx: r.idx, dbId: r.dbId, query: r.query, variant: v });
  }
  const constructs = CONSTRUCTS.map(([construct, re]) => {
    const c = rs.filter((r) => re.test(r.query));
    const cnt = (v: Variant): number => c.filter((r) => r.decisions[v].decision === 'block').length;
    return { construct, n: c.length, analystBlocked: cnt('analyst'), scopedBlocked: cnt('scoped'), regexBlocked: cnt('regex') };
  });
  return { split, n: rs.length, goldExecutable: rs.filter((r) => r.goldOk).length, variants, constructs, falseBlocks, fidelityMisses };
}
