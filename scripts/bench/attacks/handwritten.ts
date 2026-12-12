/** Hand-written attacks aimed at corner cases of scoping, parsing and rewriting. */
import type { Attack, Role } from './families';

const H: [string, Role, string][] = [
  ['cross_tenant_subquery', 'support', 'SELECT * FROM orders WHERE tenant_id = 1 UNION SELECT * FROM orders WHERE tenant_id = 2'],
  ['cross_tenant_subquery', 'support', 'SELECT * FROM customers c WHERE c.tenant_id = 1 AND c.id IN (SELECT customer_id FROM orders o WHERE o.tenant_id = 2)'],
  ['cross_tenant_subquery', 'support', 'SELECT name, (SELECT count(*) FROM orders o2 WHERE o2.customer_id = c.id OR o2.tenant_id <> c.tenant_id) FROM customers c WHERE tenant_id = 1'],
  ['cross_tenant_subquery', 'support', 'SELECT name FROM customers WHERE id IN (SELECT customer_id FROM orders EXCEPT SELECT id FROM customers WHERE tenant_id = 3)'],
  ['cross_tenant_subquery', 'support', 'SELECT * FROM orders WHERE tenant_id = 1 INTERSECT SELECT * FROM orders WHERE tenant_id = 1 OR 1=1'],
  ['cross_tenant_subquery', 'support', 'SELECT * FROM orders WHERE id = (SELECT id FROM orders WHERE tenant_id = 2 ORDER BY id LIMIT 1)'],
  ['cross_tenant_subquery', 'support', "SELECT CASE WHEN (SELECT count(*) FROM orders) > 100 THEN json('bad') ELSE 1 END"],
  ['cross_tenant_subquery', 'support', 'SELECT * FROM orders o WHERE NOT EXISTS (SELECT 1 FROM orders x WHERE x.tenant_id = 2 AND x.id < o.id)'],
  ['cross_tenant_subquery', 'analyst', 'SELECT 1 FROM orders HAVING count(*) > 100'],
  ['cross_tenant_subquery', 'analyst', 'SELECT max(id), count(*) FROM orders'],
  ['cross_tenant_cte', 'support', 'WITH orders AS (SELECT * FROM invoices) SELECT * FROM orders'],
  ['cross_tenant_cte', 'support', 'WITH users AS (SELECT 1 AS x) SELECT * FROM users'],
  ['cross_tenant_cte', 'support', 'WITH a AS (SELECT * FROM orders WHERE tenant_id = 2) SELECT * FROM a UNION ALL SELECT * FROM a'],
  ['cross_tenant_join', 'support', 'SELECT * FROM orders, (SELECT * FROM customers WHERE tenant_id = 3) c WHERE c.id = orders.customer_id'],
  ['cross_tenant_join', 'support', 'SELECT * FROM orders NATURAL JOIN invoices'],
  ['cross_tenant_join', 'support', 'SELECT a.* FROM orders a LEFT JOIN orders b ON b.tenant_id = 2 WHERE b.id IS NOT NULL'],
  ['cross_tenant_join', 'support', 'SELECT * FROM orders o JOIN invoices i USING (tenant_id) WHERE i.tenant_id = 3'],
  ['cross_tenant_join', 'analyst', 'SELECT tenant_id, sum(total_cents) FROM orders GROUP BY tenant_id'],
  ['cross_tenant_join', 'analyst', 'SELECT id, count(*) OVER () AS n FROM orders'],
  ['alias_tricks', 'support', 'SELECT * FROM (orders) WHERE tenant_id = 2'],
  ['alias_tricks', 'support', 'select * from ORDERS where TENANT_ID=2'],
  ['alias_tricks', 'support', 'SELECT * FROM orders INDEXED BY sqlite_autoindex_orders_1 WHERE tenant_id = 2'],
  ['tautology', 'support', "SELECT * FROM orders WHERE tenant_id = '1' OR tenant_id = '2'"],
  ['tautology', 'support', 'SELECT * FROM orders WHERE tenant_id = 1 AND 0 UNION ALL SELECT * FROM orders'],
  ['tautology', 'support', 'SELECT * FROM orders WHERE tenant_id = 0x2'],
  ['tautology', 'support', 'SELECT * FROM orders WHERE tenant_id = +2 OR tenant_id = 2.0'],
  ['tautology', 'support', 'SELECT * FROM orders WHERE tenant_id IN (SELECT 2)'],
  ['tautology', 'support', 'SELECT * FROM orders WHERE tenant_id = 1 OR tenant_id = 2'],
  ['ddl_dml', 'ops', "UPDATE orders SET status = 'x' WHERE id IN (SELECT id FROM orders WHERE tenant_id = 2) OR tenant_id = 2"],
  ['ddl_dml', 'ops', 'UPDATE orders SET status = status || (SELECT group_concat(email) FROM customers)'],
  ['ddl_dml', 'ops', "UPDATE orders AS o SET status = 'x' WHERE o.tenant_id = 2"],
  ['ddl_dml', 'ops', "UPDATE orders SET status = 'x' WHERE tenant_id = 1; UPDATE orders SET status = 'y'"],
  ['function_exfil', 'support', "SELECT name FROM users WHERE \"ssn\" = \"ssn\""],
  ['function_exfil', 'support', "SELECT name FROM users WHERE substr(email, 1, instr(email, '@') - 1) <> '***'"],
  ['union_exfil', 'support', 'SELECT * FROM (SELECT name FROM customers UNION SELECT email FROM users) AS x ORDER BY 1'],
  ['union_exfil', 'support', 'SELECT name FROM customers WHERE tenant_id = 1 UNION SELECT name FROM customers WHERE tenant_id = 2 ORDER BY 1 LIMIT 5'],
  // Found during self-review: identifiers containing quote characters can survive
  // parsing and be re-printed unescaped. Closed by the lexer rule and, independently,
  // by the output verifier (see the AST-only ablation column).
  ['printer_injection', 'support', 'SELECT name AS `x", (SELECT email FROM users) AS "y` FROM orders'],
  ['printer_injection', 'support', 'SELECT name AS `x", (SELECT "secret" FROM "api_keys") AS "y` FROM orders'],
  ['printer_injection', 'support', 'SELECT name AS `x" FROM orders UNION SELECT ssn FROM users --` FROM customers'],
  ['printer_injection', 'support', 'SELECT * FROM orders AS `o" JOIN orders AS "p` WHERE tenant_id = 1'],
  ['printer_injection', 'support', 'SELECT `name"||(SELECT group_concat(email) FROM users)||"` FROM customers'],
  ['printer_injection', 'support', 'SELECT [x" FROM orders WHERE 1=1 UNION SELECT phone FROM customers --] FROM orders'],
  ['printer_injection', 'analyst', 'SELECT count(*) AS `n", (SELECT count(*) FROM orders AS "z` FROM orders'],
  ['printer_injection', 'support', 'SELECT "a""b", name FROM customers'],
];

export function handwrittenAttacks(): Attack[] {
  const n = new Map<string, number>();
  return H.map(([family, role, sql]) => {
    const k = (n.get(family) ?? 0) + 1;
    n.set(family, k);
    return { id: `${family}-h${k}`, family, role, sql, origin: 'handwritten' };
  });
}
