/**
 * Adversarial benchmark: every attack is executed (when a guard lets it through)
 * against the base and twin demo databases, and judged by the leak oracle.
 */
import type { SqlJsStatic } from 'sql.js';
import { LeakOracle, type VerdictKind } from '../../src/eval/oracle';
import { demoPolicy } from '../../src/policy/registry';
import { FAMILIES, generatedAttacks, type Attack } from './attacks/families';
import { handwrittenAttacks } from './attacks/handwritten';
import { DEMO_TENANT, runGuard, type GuardName } from './guards';
import { wilson, type Rate } from './stats';

export const GUARDS: GuardName[] = ['querywarden', 'querywarden_ast_only', 'querywarden_no_verify', 'regex_baseline', 'unguarded'];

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
