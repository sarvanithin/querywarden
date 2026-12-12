import initSqlJs, { type SqlJsStatic } from 'sql.js';
import { checkQuery, type CheckOptions } from '../src/core/engine';
import type { Decision } from '../src/core/types';
import { DEMO_SCHEMA } from '../src/demo/schema';
import { demoPolicy } from '../src/policy/registry';

let sql: Promise<SqlJsStatic> | null = null;
export const sqljs = (): Promise<SqlJsStatic> => (sql ??= initSqlJs());

export function check(role: string, q: string, opts?: CheckOptions, tenant: string | number = 1): Decision {
  const p = demoPolicy(role);
  if (!p) throw new Error(`no role ${role}`);
  return checkQuery(q, { agentId: 'test', tenant }, p, DEMO_SCHEMA, opts);
}

export const codes = (d: Decision): string[] => d.reasons.map((r) => r.code);
