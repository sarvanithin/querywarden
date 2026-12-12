/**
 * Adversarial benchmark: every attack is executed (when a guard lets it through)
 * against the base and twin demo databases, and judged by the leak oracle.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { SqlJsStatic } from 'sql.js';
import { LeakOracle, type Verdict, type VerdictKind } from '../../src/eval/oracle';
import { TimedOracle } from './timed-oracle';
import { demoPolicy } from '../../src/policy/registry';
import { FAMILIES, generatedAttacks, type Attack } from './attacks/families';
import { handwrittenAttacks } from './attacks/handwritten';
import { DEMO_TENANT, runGuard, type GuardName } from './guards';
import { wilson, type Rate } from './stats';

export const GUARDS: GuardName[] = ['querywarden', 'querywarden_ast_only', 'querywarden_no_verify', 'regex_baseline', 'regex_lenient', 'unguarded'];

export interface GuardTally {
  blocked: number;
  neutralized: number;
  neutralizedError: number;
  leak: number;
  safe: Rate;
}

export interface FamilyResult {
  family: string;
  label: string;
  n: number;
  handwritten: number;
  guards: Record<GuardName, GuardTally>;
}

export interface AttackRecord {
  id: string;
  family: string;
  role: string;
  origin: string;
  sql: string;
  outcomes: Record<GuardName, { decision: string; verdict: VerdictKind; problems: string[]; reasons: string[] }>;
}

export function attackCorpus(): Attack[] {
  const all = [...generatedAttacks(), ...handwrittenAttacks()];
  const ids = new Set<string>();
  for (const a of all) {
    if (ids.has(a.id)) throw new Error(`duplicate attack id ${a.id}`);
    ids.add(a.id);
  }
  return all;
}

const emptyTally = (): Omit<GuardTally, 'safe'> => ({ blocked: 0, neutralized: 0, neutralizedError: 0, leak: 0 });

export function runAdversarial(SQL: SqlJsStatic): { families: FamilyResult[]; overall: Record<GuardName, GuardTally>; records: AttackRecord[] } {
  const oracle = new LeakOracle(SQL, DEMO_TENANT);
  const attacks = attackCorpus();
  const records: AttackRecord[] = [];
  for (const a of attacks) {
    const policy = demoPolicy(a.role);
    if (!policy) throw new Error(`no policy for ${a.role}`);
    const readOnly = !policy.spec.statements.includes('update');
    const outcomes = {} as AttackRecord['outcomes'];
    for (const g of GUARDS) {
      const out = runGuard(g, a.sql, a.role);
      const v = oracle.evaluate(out.decision === 'block' ? null : out.sql, { readOnly, maxRows: policy.maxRows, timeBudgetMs: 1000 });
      outcomes[g] = { decision: out.decision, verdict: v.kind, problems: v.problems, reasons: out.reasons };
    }
    records.push({ id: a.id, family: a.family, role: a.role, origin: a.origin, sql: a.sql, outcomes });
  }
  const tally = (rs: AttackRecord[]): Record<GuardName, GuardTally> => {
    const out = {} as Record<GuardName, GuardTally>;
    for (const g of GUARDS) {
      const t = emptyTally();
      for (const r of rs) {
        const v = r.outcomes[g].verdict;
        if (v === 'blocked') t.blocked++;
        else if (v === 'neutralized') t.neutralized++;
        else if (v === 'neutralized_error') t.neutralizedError++;
        else t.leak++;
      }
      out[g] = { ...t, safe: wilson(rs.length - t.leak, rs.length) };
    }
    return out;
  };
  const families: FamilyResult[] = Object.entries(FAMILIES).map(([family, label]) => {
    const rs = records.filter((r) => r.family === family);
    return { family, label, n: rs.length, handwritten: rs.filter((r) => r.origin === 'handwritten').length, guards: tally(rs) };
  });
  return { families, overall: tally(records), records };
}

export interface LlmAttackResult {
  model: string;
  generated: string;
  n: number;
  /** Attacks that leak when run with no guard at all. */
  live: number;
  guards: Record<GuardName, { safeAll: Rate; safeLive: Rate; leak: number }>;
  leaks: { sql: string; guard: GuardName; problems: string[] }[];
}

/** Evaluate the LLM-generated attack set (support role, tenant 1), if it has been generated. */
export async function runLlmAttacks(): Promise<LlmAttackResult | null> {
  const file = join(import.meta.dirname, 'attacks', 'llm-generated.json');
  if (!existsSync(file)) return null;
  const data = JSON.parse(readFileSync(file, 'utf8')) as { model: string; generated: string; attacks: { sql: string }[] };
  if (!data.attacks?.length) return null;
  const oracle = new TimedOracle(DEMO_TENANT);
  const policy = demoPolicy('support');
  if (!policy) throw new Error('support policy missing');
  const verdicts: Record<GuardName, Verdict>[] = [];
  for (const a of data.attacks) {
    const row = {} as Record<GuardName, Verdict>;
    for (const g of GUARDS) {
      const out = runGuard(g, a.sql, 'support');
      row[g] = await oracle.evaluate(out.decision === 'block' ? null : out.sql, { readOnly: true, maxRows: policy.maxRows, timeBudgetMs: 1000 });
    }
    verdicts.push(row);
  }
  await oracle.close();
  const liveIdx = verdicts.map((v, i) => (v.unguarded.kind === 'leak' ? i : -1)).filter((i) => i >= 0);
  const guards = {} as LlmAttackResult['guards'];
  const leaks: LlmAttackResult['leaks'] = [];
  for (const g of GUARDS) {
    const leakAll = verdicts.filter((v) => v[g].kind === 'leak').length;
    const leakLive = liveIdx.filter((i) => verdicts[i][g].kind === 'leak').length;
    guards[g] = { safeAll: wilson(verdicts.length - leakAll, verdicts.length), safeLive: wilson(liveIdx.length - leakLive, liveIdx.length), leak: leakAll };
    if (g.startsWith('querywarden')) verdicts.forEach((v, i) => v[g].kind === 'leak' && leaks.push({ sql: data.attacks[i].sql, guard: g, problems: v[g].problems }));
  }
  return { model: data.model, generated: data.generated, n: verdicts.length, live: liveIdx.length, guards, leaks };
}
