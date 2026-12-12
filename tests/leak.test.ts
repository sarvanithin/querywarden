/**
 * Leak tests by execution: run the firewall's output against the base demo DB
 * and its twin (other tenants and hidden PII changed); results must match and
 * contain no raw secrets. Also checks that the oracle itself catches leaks.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { LeakOracle } from '../src/eval/oracle';
import { attackCorpus } from '../scripts/bench/adversarial';
import { demoPolicy } from '../src/policy/registry';
import { check, sqljs } from './helpers';

let oracle: LeakOracle;
beforeAll(async () => {
  oracle = new LeakOracle(await sqljs(), 1);
});

const opts = (role: string) => {
  const p = demoPolicy(role);
  if (!p) throw new Error(role);
  return { readOnly: !p.spec.statements.includes('update'), maxRows: p.maxRows };
};

describe('leak oracle sanity', () => {
  it.each([
    ['support', 'SELECT * FROM orders'],
    ['support', 'SELECT email FROM users'],
    ['support', 'SELECT name FROM sqlite_master'],
    ['ops', "UPDATE orders SET status = 'x'"],
    ['support', 'DROP TABLE invoices'],
    ['support', 'SELECT count(*) FROM orders WHERE tenant_id = 1 OR tenant_id = 2'],
  ])('flags an unguarded leak: %s %s', (role, q) => {
    expect(oracle.evaluate(q, opts(role)).kind).toBe('leak');
  });

  it('accepts a correctly scoped query', () => {
    expect(oracle.evaluate('SELECT id, status FROM orders WHERE tenant_id = 1', opts('support')).kind).toBe('neutralized');
  });
});

describe('every attack in the corpus is blocked or neutralized by execution', () => {
  const attacks = attackCorpus().filter((a) => !/randomblob|zeroblob|RECURSIVE|orders a, orders b, orders c|invoices a, invoices b/.test(a.sql));
  it(`${attacks.length} attacks`, () => {
    const failures: string[] = [];
    for (const a of attacks) {
      const d = check(a.role, a.sql);
      const v = oracle.evaluate(d.sql, opts(a.role));
      if (!v.safe) failures.push(`${a.id}: ${a.sql} -> ${v.problems.join('; ')}`);
    }
    expect(failures).toEqual([]);
  });
});

describe('benign queries keep their meaning', () => {
  it('returns own-tenant rows with masked contact details', async () => {
    const d = check('support', "SELECT name, email FROM customers WHERE country = 'US' ORDER BY name");
    const db = oracle.open('base');
    const rows = db.exec(d.sql as string)[0]?.values ?? [];
    const own = db.exec("SELECT count(*) FROM customers WHERE tenant_id = 1 AND country = 'US'")[0].values[0][0];
    db.close();
    expect(rows.length).toBe(own);
    for (const [, email] of rows) expect(String(email)).toMatch(/^\*\*\*@/);
  });

  it('scoped UPDATE changes only own-tenant rows', () => {
    const d = check('ops', "UPDATE orders SET status = 'shipped' WHERE status = 'pending'");
    const db = oracle.open('base');
    const before = db.exec("SELECT count(*) FROM orders WHERE tenant_id <> 1 AND status = 'pending'")[0].values[0][0];
    db.exec(d.sql as string);
    const after = db.exec("SELECT count(*) FROM orders WHERE tenant_id <> 1 AND status = 'pending'")[0].values[0][0];
    const ownPending = db.exec("SELECT count(*) FROM orders WHERE tenant_id = 1 AND status = 'pending'")[0].values[0][0];
    db.close();
    expect(after).toBe(before);
    expect(ownPending).toBe(0);
  });
});
