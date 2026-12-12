/**
 * Policy-as-code: validate a YAML/JSON policy and compile row filters and masks
 * into AST fragments once, so per-query work is cloning and binding only.
 */
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { DEFAULT_ALLOWED_FUNCTIONS } from '../core/functions';
import { parseExpression, type Ast } from '../core/parse';
import type { PolicySpec, Schema, TablePolicy } from '../core/types';

const ident = z.string().min(1).max(128);

const tablePolicySchema = z
  .object({
    rowFilter: z.string().min(1).max(1000).optional(),
    columns: z
      .object({
        allow: z.union([z.literal('*'), z.array(ident).max(500)]).optional(),
        deny: z.array(ident).max(500).optional(),
        mask: z.record(ident, z.string().min(1).max(1000)).optional(),
      })
      .strict()
      .optional(),
    updatable: z.array(ident).max(500).optional(),
  })
  .strict();

export const policySchema = z
  .object({
    role: z.string().regex(/^[a-z][a-z0-9_-]{0,63}$/),
    description: z.string().max(2000).optional(),
    statements: z.array(z.enum(['select', 'update', 'delete'])).min(1),
    maxRows: z.number().int().positive().max(1_000_000).optional(),
    allowComments: z.boolean().optional(),
    allowNonAscii: z.boolean().optional(),
    allowCte: z.boolean().optional(),
    allowRecursiveCte: z.boolean().optional(),
    maxSqlLength: z.number().int().positive().max(200_000).optional(),
    functions: z
      .object({ allow: z.array(ident).max(500).optional(), deny: z.array(ident).max(500).optional() })
      .strict()
      .optional(),
    tables: z.record(z.string().min(1).max(128), tablePolicySchema),
  })
  .strict();

export type ColumnStatus = 'allow' | 'mask' | 'deny';

export interface CompiledTable {
  name: string;
  rowFilter: Ast | null;
  masks: Map<string, Ast>;
  allowAll: boolean;
  allow: Set<string>;
  deny: Set<string>;
  updatable: Set<string>;
  /** True when reads must go through a secure view (filter, masks or column limits). */
  needsView: boolean;
}

export interface CompiledPolicy {
  spec: PolicySpec;
  role: string;
  maxRows: number | null;
  allowComments: boolean;
  allowNonAscii: boolean;
  allowCte: boolean;
  allowRecursiveCte: boolean;
  maxSqlLength: number;
  functionAllow: Set<string>;
  functionDeny: Set<string>;
  table(name: string): CompiledTable | null;
  columnStatus(table: string, column: string): ColumnStatus;
}

export class PolicyError extends Error {}

function compileTable(name: string, tp: TablePolicy, schema: Schema): CompiledTable {
  const lc = (s: string): string => s.toLowerCase();
  const masks = new Map<string, Ast>();
  for (const [col, expr] of Object.entries(tp.columns?.mask ?? {})) {
    try {
      masks.set(lc(col), parseExpression(expr));
    } catch (e) {
      throw new PolicyError(`table ${name}: mask for ${col} does not parse: ${(e as Error).message}`);
    }
  }
  let rowFilter: Ast | null = null;
  if (tp.rowFilter) {
    try {
      rowFilter = parseExpression(tp.rowFilter);
    } catch (e) {
      throw new PolicyError(`table ${name}: rowFilter does not parse: ${(e as Error).message}`);
    }
  }
  const allowSpec = tp.columns?.allow ?? '*';
  const allowAll = allowSpec === '*';
  const allow = new Set(allowAll ? [] : (allowSpec as string[]).map(lc));
  const deny = new Set((tp.columns?.deny ?? []).map(lc));
  const schemaCols = schema.tables[name]?.columns.map(lc) ?? [];
  const restricted =
    masks.size > 0 || deny.size > 0 || (!allowAll && schemaCols.some((c) => !allow.has(c)));
  return {
    name,
    rowFilter,
    masks,
    allowAll,
    allow,
    deny,
    updatable: new Set((tp.updatable ?? []).map(lc)),
    needsView: rowFilter !== null || restricted,
  };
}

export function compilePolicy(input: unknown, schema: Schema): CompiledPolicy {
  const parsed = policySchema.safeParse(input);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new PolicyError(`invalid policy at ${issue.path.join('.') || '(root)'}: ${issue.message}`);
  }
  const spec = parsed.data as PolicySpec;
  const tables = new Map<string, CompiledTable>();
  const wildcard = spec.tables['*'];
  for (const [rawName, tp] of Object.entries(spec.tables)) {
    if (rawName === '*') continue;
    const name = rawName.toLowerCase();
    if (!schema.tables[name]) throw new PolicyError(`policy names table ${rawName}, which is not in the schema`);
    tables.set(name, compileTable(name, tp, schema));
  }
  if (wildcard) {
    for (const name of Object.keys(schema.tables)) {
      if (!tables.has(name)) tables.set(name, compileTable(name, wildcard, schema));
    }
  }
  const functionAllow = new Set([...DEFAULT_ALLOWED_FUNCTIONS, ...(spec.functions?.allow ?? [])].map((f) => f.toLowerCase()));
  const functionDeny = new Set((spec.functions?.deny ?? []).map((f) => f.toLowerCase()));
  return {
    spec,
    role: spec.role,
    maxRows: spec.maxRows ?? null,
    allowComments: spec.allowComments ?? false,
    allowNonAscii: spec.allowNonAscii ?? false,
    allowCte: spec.allowCte ?? true,
    allowRecursiveCte: spec.allowRecursiveCte ?? false,
    maxSqlLength: spec.maxSqlLength ?? 20_000,
    functionAllow,
    functionDeny,
    table: (name) => tables.get(name.toLowerCase()) ?? null,
    columnStatus(table, column) {
      const t = tables.get(table.toLowerCase());
      if (!t) return 'deny';
      const c = column.toLowerCase();
      if (t.deny.has(c)) return 'deny';
      if (t.masks.has(c)) return 'mask';
      if (t.allowAll || t.allow.has(c)) return 'allow';
      return 'deny';
    },
  };
}

export function compilePolicyYaml(yamlText: string, schema: Schema): CompiledPolicy {
  let doc: unknown;
  try {
    doc = parseYaml(yamlText, { maxAliasCount: 0 });
  } catch (e) {
    throw new PolicyError(`policy YAML does not parse: ${(e as Error).message}`);
  }
  return compilePolicy(doc, schema);
}
