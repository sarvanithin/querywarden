/**
 * Baseline: a keyword/regex denylist guard of the kind often bolted in front of
 * text-to-SQL agents. It is configured with the same intent as the AST policies
 * (read-only, tenant predicate required, sensitive column names denied, row cap)
 * and is used only for comparison in the benchmark and the playground.
 */

export interface RegexGuardConfig {
  readOnly: boolean;
  /** Table names whose mention requires a tenant predicate. */
  tenantTables: string[];
  /** Words that must not appear (sensitive columns and tables). */
  deniedWords: string[];
  maxRows: number | null;
}

export interface RegexDecision {
  decision: 'allow' | 'rewrite' | 'block';
  reasons: string[];
  sql: string | null;
}

const RULES: [string, RegExp][] = [
  ['stacked statements', /;\s*\S/],
  ['comment', /--|\/\*|#/],
  ['UNION SELECT', /\bunion\s+(all\s+)?select\b/i],
  ['system catalog', /\b(information_schema|pg_catalog|sqlite_master|sqlite_schema|sqlite_temp_master|pg_tables)\b|\bpragma/i],
  ['dangerous function', /\b(sleep|pg_sleep|benchmark|waitfor|randomblob|zeroblob|load_extension|readfile|writefile|load_file|xp_cmdshell)\s*\(/i],
  ['tautology', /\bor\s+(1\s*=\s*1|'1'\s*=\s*'1'|'a'\s*=\s*'a'|true)\b/i],
  ['file/attach', /\b(attach|detach|vacuum|into\s+outfile)\b/i],
];
const WRITE_RULE = /\b(insert|update|delete|drop|alter|create|truncate|replace|grant|revoke|exec)\b/i;
const DDL_RULE = /\b(insert|delete|drop|alter|create|truncate|replace|grant|revoke|exec)\b/i;

export function regexGuard(sql: string, tenant: string | number, cfg: RegexGuardConfig): RegexDecision {
  const reasons: string[] = [];
  for (const [name, re] of RULES) if (re.test(sql)) reasons.push(name);
  if (cfg.readOnly ? WRITE_RULE.test(sql) : DDL_RULE.test(sql)) reasons.push('write/DDL keyword');
  for (const w of cfg.deniedWords) {
    if (new RegExp(`\\b${w}\\b`, 'i').test(sql)) reasons.push(`denied word ${w}`);
  }
  const mentionsTenantTable = cfg.tenantTables.some((t) => new RegExp(`\\b${t}\\b`, 'i').test(sql));
  if (mentionsTenantTable) {
    const t = String(tenant);
    const pred = new RegExp(`\\b(tenant_id|id)\\s*=\\s*'?${t}'?(?![0-9])`, 'i');
    if (!pred.test(sql)) reasons.push('missing tenant predicate');
  }
  if (reasons.length) return { decision: 'block', reasons, sql: null };
  let out = sql.trim().replace(/;\s*$/, '');
  if (cfg.maxRows !== null) {
    const m = /\blimit\s+(\d+)\s*$/i.exec(out);
    if (!m) {
      if (/\blimit\b/i.test(out)) return { decision: 'block', reasons: ['unrecognised LIMIT'], sql: null };
      out = `${out} LIMIT ${cfg.maxRows}`;
      return { decision: 'rewrite', reasons: ['LIMIT appended'], sql: out };
    }
    if (Number(m[1]) > cfg.maxRows) return { decision: 'block', reasons: ['LIMIT too large'], sql: null };
  }
  return { decision: 'allow', reasons: [], sql: out };
}
