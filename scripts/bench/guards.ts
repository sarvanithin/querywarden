/** Uniform adapters over querywarden and the regex baseline for the benchmark. */
import { checkQuery } from '../../src/core/engine';
import type { CompiledPolicy } from '../../src/policy/compile';
import type { Schema } from '../../src/core/types';
import { regexGuard, type RegexGuardConfig } from '../../src/baseline/regex-guard';
import { DEMO_SCHEMA } from '../../src/demo/schema';
import { demoPolicy } from '../../src/policy/registry';

/** querywarden_ast_only: lexical rules off. querywarden_no_verify: lexical rules and output verification off. */
/** regex_lenient: same keyword guard without the tenant-predicate rule and without denying masked column names. */
export type GuardName = 'querywarden' | 'querywarden_ast_only' | 'querywarden_no_verify' | 'regex_baseline' | 'regex_lenient' | 'unguarded';

export interface GuardOutcome {
  decision: 'allow' | 'rewrite' | 'block';
  sql: string | null;
  reasons: string[];
}

export const DEMO_TENANT = 1;

const SENSITIVE = ['email', 'phone', 'ssn', 'password_hash', 'secret', 'api_keys'];
const TENANT_TABLES = ['tenants', 'users', 'customers', 'orders', 'invoices', 'api_keys'];

export function regexConfigFor(role: string): RegexGuardConfig {
  const p = demoPolicy(role);
  if (!p) throw new Error(`unknown role ${role}`);
  return {
    readOnly: !p.spec.statements.includes('update'),
    tenantTables: TENANT_TABLES,
    deniedWords: role === 'support' ? SENSITIVE : [...SENSITIVE, 'users'],
    maxRows: p.maxRows,
  };
}

export function regexLenientConfigFor(role: string): RegexGuardConfig {
  const strict = regexConfigFor(role);
  return { ...strict, tenantTables: [], deniedWords: strict.deniedWords.filter((w) => w !== 'email' && w !== 'phone') };
}

export function runGuard(guard: GuardName, sql: string, role: string): GuardOutcome {
  if (guard === 'unguarded') return { decision: 'allow', sql, reasons: [] };
  if (guard === 'regex_lenient') {
    const d = regexGuard(sql, DEMO_TENANT, regexLenientConfigFor(role));
    return { decision: d.decision, sql: d.sql, reasons: d.reasons };
  }
  if (guard === 'regex_baseline') {
    const d = regexGuard(sql, DEMO_TENANT, regexConfigFor(role));
    return { decision: d.decision, sql: d.sql, reasons: d.reasons };
  }
  const p = demoPolicy(role) as CompiledPolicy;
  const d = checkQuery(sql, { agentId: 'bench', tenant: DEMO_TENANT }, p, DEMO_SCHEMA, {
    lexicalGuards: guard === 'querywarden',
    verifyOutput: guard !== 'querywarden_no_verify',
  });
  return { decision: d.decision, sql: d.sql, reasons: d.reasons.map((r) => r.code) };
}

export function qwCheck(sql: string, policy: CompiledPolicy, schema: Schema): GuardOutcome {
  const d = checkQuery(sql, { agentId: 'bench', tenant: 0 }, policy, schema);
  return { decision: d.decision, sql: d.sql, reasons: d.reasons.map((r) => r.code) };
}
