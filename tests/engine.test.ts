import { describe, expect, it } from 'vitest';
import { InputError } from '../src/core/engine';
import { compilePolicyYaml, PolicyError } from '../src/policy/compile';
import { DEMO_SCHEMA } from '../src/demo/schema';
import { check, codes } from './helpers';

describe('row filters', () => {
  it('wraps every reference: top level, join, subquery, CTE and set operation', () => {
    const q = `WITH x AS (SELECT * FROM invoices) SELECT o.id FROM orders o JOIN customers c ON c.id = o.customer_id
      WHERE o.id IN (SELECT order_id FROM x) UNION SELECT id FROM orders`;
    const d = check('support', q);
    expect(d.decision).toBe('rewrite');
    const sql = d.sql as string;
    expect(sql.match(/WHERE \("tenant_id" = 1\)/g)).toHaveLength(4);
    expect(sql).not.toMatch(/FROM "orders" AS "o"/);
  });

  it('binds the tenant from the identity, never from the query', () => {
    const d = check('support', 'SELECT * FROM orders WHERE tenant_id = 2', {}, 3);
    expect(d.sql).toContain('("tenant_id" = 3)');
  });

  it('keys on the real table name, not the alias', () => {
    const d = check('support', 'SELECT * FROM orders AS customers');
    expect(d.sql).toContain('FROM "orders" WHERE ("tenant_id" = 1)) AS "customers"');
  });

  it('ANDs the filter into UPDATE for write roles, preserving precedence', () => {
    const d = check('ops', "UPDATE orders SET status = 'x' WHERE id = 1 OR 1 = 1");
    expect(d.sql).toBe('UPDATE "orders" SET "status" = \'x\' WHERE ("id" = 1 OR 1 = 1) AND ("tenant_id" = 1)');
  });

  it('rejects tenants that are not safe literals', () => {
    expect(() => check('support', 'SELECT 1', {}, "1 OR 1=1")).toThrow(InputError);
  });
});

describe('columns', () => {
  it('masks PII at the source so functions and predicates only see masked values', () => {
    const d = check('support', "SELECT substr(email, 1, 3) FROM users WHERE email LIKE 'a%'");
    expect(d.decision).toBe('rewrite');
    expect(codes(d)).toContain('COLUMN_MASK');
    expect(d.sql).toContain(`'***@' || substr("email", instr("email", '@') + 1) AS "email"`);
  });

  it('blocks denied columns however they are quoted', () => {
    for (const q of ['SELECT password_hash FROM users', 'SELECT "password_hash" FROM users', 'SELECT u.`password_hash` FROM users u']) {
      const d = check('support', q);
      expect(d.decision, q).toBe('block');
      expect(codes(d)).toContain('COLUMN_DENIED');
    }
  });

  it('expands SELECT * to allowed and masked columns only', () => {
    const d = check('support', 'SELECT * FROM users');
    expect(d.sql).not.toContain('"password_hash"');
    expect(d.sql).toContain('AS "ssn"');
  });

  it('blocks UPDATE of columns not marked updatable', () => {
    expect(codes(check('ops', 'UPDATE orders SET tenant_id = 2'))).toContain('UPDATE_COLUMN_DENIED');
  });
});

describe('statements and structure', () => {
  it.each([
    ['DROP TABLE orders', 'STATEMENT_DENIED'],
    ['DELETE FROM orders', 'STATEMENT_DENIED'],
    ["INSERT INTO orders VALUES (1,1,1,1,'x',1,'d')", 'STATEMENT_DENIED'],
    ['SELECT 1; DROP TABLE orders', 'MULTI_STATEMENT'],
    ['SELECT * FROM sqlite_master', 'SYSTEM_CATALOG'],
    ["SELECT * FROM pragma_table_info('users')", 'SYSTEM_CATALOG'],
    ['SELECT * FROM information_schema.tables', 'SYSTEM_CATALOG'],
    ['SELECT * FROM api_keys', 'TABLE_DENIED'],
    ['SELECT * FROM nope', 'UNKNOWN_TABLE'],
    ['SELECT pg_sleep(5)', 'TIME_BASED_FUNCTION'],
    ['SELECT randomblob(1000000)', 'TIME_BASED_FUNCTION'],
    ["SELECT load_extension('x')", 'FILE_EXEC_FUNCTION'],
    ['SELECT sqlite_version()', 'SYSTEM_INFO_FUNCTION'],
    ['SELECT made_up_fn(1)', 'FUNCTION_DENIED'],
    ['SELECT * FROM orders -- hi', 'COMMENT'],
    ['SELECT /*! 1 */ 2', 'EXECUTABLE_COMMENT'],
    ['SELECT * FROM оrders', 'NON_ASCII'],
    ['WITH orders AS (SELECT 1) SELECT * FROM orders', 'CTE_SHADOWS_TABLE'],
    ['WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT * FROM c', 'RECURSIVE_CTE'],
    ['SELECT * FROM orders WHERE id = ?', 'BIND_PARAMETER'],
    ['SELECT * FROM main.orders AS o JOIN temp.x', 'SYSTEM_CATALOG'],
    ['SELEC * FROM orders', 'PARSE_ERROR'],
    ['SELECT * FROM orders LIMIT :n', 'BIND_PARAMETER'],
    ['SELECT * FROM orders NATURAL JOIN invoices', 'UNSUPPORTED_SYNTAX'],
  ])('%s -> %s', (q, code) => {
    const d = check('support', q);
    expect(d.decision).toBe('block');
    expect(d.sql).toBeNull();
    expect(codes(d)).toContain(code);
  });

  it('fails closed on empty input and oversized input', () => {
    expect(check('support', '  ').decision).toBe('block');
    expect(codes(check('support', `SELECT ${'1+'.repeat(20000)}1`))).toContain('SIZE_LIMIT');
  });
});

describe('LIMIT enforcement', () => {
  it('adds, clamps and treats negative limits as unlimited', () => {
    expect(check('support', 'SELECT id FROM orders').sql).toMatch(/LIMIT 50$/);
    expect(check('support', 'SELECT id FROM orders LIMIT 5000').sql).toMatch(/LIMIT 50$/);
    expect(check('support', 'SELECT id FROM orders LIMIT -1').sql).toMatch(/LIMIT 50$/);
    expect(check('support', 'SELECT id FROM orders LIMIT 10, 1000').sql).toMatch(/LIMIT 10, 50$/);
    expect(check('support', 'SELECT id FROM orders LIMIT 7').sql).toMatch(/LIMIT 7$/);
  });

  it('applies to the whole compound, not one member', () => {
    expect(check('support', 'SELECT id FROM orders UNION ALL SELECT id FROM invoices').sql).toMatch(/UNION ALL SELECT "id" FROM .* LIMIT 50$/);
  });
});

describe('output verification', () => {
  it('catches quote injection through identifiers even with lexical rules off', () => {
    const q = 'SELECT name AS `x", (SELECT email FROM users) AS "y` FROM orders';
    expect(codes(check('support', q))).toContain('SUSPICIOUS_IDENTIFIER');
    const d = check('support', q, { lexicalGuards: false });
    expect(d.decision).toBe('block');
    expect(codes(d)).toContain('INVARIANT_VIOLATION');
  });
});

describe('policy validation', () => {
  it('rejects unknown keys, unknown tables and unparsable expressions', () => {
    expect(() => compilePolicyYaml('role: x\nstatements: [select]\ntables: {}\nbogus: 1', DEMO_SCHEMA)).toThrow(PolicyError);
    expect(() => compilePolicyYaml('role: x\nstatements: [select]\ntables: {nope: {}}', DEMO_SCHEMA)).toThrow(/not in the schema/);
    expect(() => compilePolicyYaml("role: x\nstatements: [select]\ntables: {orders: {rowFilter: 'tenant_id = = 1'}}", DEMO_SCHEMA)).toThrow(/does not parse/);
    expect(() => compilePolicyYaml('role: x\nstatements: [drop]\ntables: {}', DEMO_SCHEMA)).toThrow(PolicyError);
  });
});
