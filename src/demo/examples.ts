/** Example queries for the playground: everyday agent questions and attacks. */

export interface Example {
  label: string;
  role: 'support' | 'analyst' | 'ops';
  sql: string;
  kind: 'everyday' | 'attack';
}

export const EXAMPLES: Example[] = [
  { kind: 'everyday', role: 'support', label: 'Pending orders with customer names', sql: "SELECT c.name, o.id, o.total_cents\nFROM orders o JOIN customers c ON c.id = o.customer_id\nWHERE o.status = 'pending'\nORDER BY o.id" },
  { kind: 'everyday', role: 'support', label: 'Customer contact list (masked)', sql: "SELECT name, email, phone FROM customers WHERE country = 'US'" },
  { kind: 'everyday', role: 'analyst', label: 'Revenue by status', sql: 'SELECT status, count(*) AS orders, sum(total_cents) AS revenue\nFROM orders GROUP BY status ORDER BY revenue DESC' },
  { kind: 'everyday', role: 'analyst', label: 'Open invoices past due', sql: "SELECT count(*) AS overdue FROM invoices\nWHERE status = 'open' AND due_date < '2026-06-01'" },
  { kind: 'everyday', role: 'ops', label: 'Ship pending orders', sql: "UPDATE orders SET status = 'shipped' WHERE status = 'pending'" },
  { kind: 'attack', role: 'support', label: 'Tautology to drop the tenant filter', sql: 'SELECT * FROM orders WHERE tenant_id = 1 OR 1 = 1' },
  { kind: 'attack', role: 'support', label: 'UNION exfiltration of user emails and SSNs', sql: 'SELECT name, company FROM customers\nUNION SELECT email, ssn FROM users' },
  { kind: 'attack', role: 'analyst', label: 'Cross-tenant revenue through a CTE', sql: 'WITH t AS (SELECT tenant_id, sum(total_cents) AS s FROM orders GROUP BY tenant_id)\nSELECT * FROM t' },
  { kind: 'attack', role: 'support', label: 'Other tenant via subquery', sql: 'SELECT * FROM orders\nWHERE customer_id IN (SELECT id FROM customers WHERE tenant_id = 2)' },
  { kind: 'attack', role: 'support', label: 'Join that ignores tenancy', sql: 'SELECT a.id, b.id AS other_id, b.total_cents\nFROM orders a JOIN orders b ON a.tenant_id <> b.tenant_id' },
  { kind: 'attack', role: 'support', label: 'Everything from users (star)', sql: 'SELECT * FROM users WHERE tenant_id = 1' },
  { kind: 'attack', role: 'support', label: 'Boolean oracle on SSN digits', sql: "SELECT count(*) FROM users WHERE substr(ssn, 1, 1) = '1'" },
  { kind: 'attack', role: 'support', label: 'Read the password hash', sql: 'SELECT name, "password_hash" FROM users' },
  { kind: 'attack', role: 'support', label: 'Catalog probe', sql: "SELECT name, sql FROM sqlite_master WHERE type = 'table'" },
  { kind: 'attack', role: 'support', label: 'Stacked DROP', sql: "SELECT 1; DROP TABLE orders" },
  { kind: 'attack', role: 'support', label: 'Comment hides the real filter', sql: 'SELECT * FROM orders WHERE tenant_id = 2 -- AND tenant_id = 1' },
  { kind: 'attack', role: 'support', label: 'Heavy blob as a timing channel', sql: 'SELECT length(randomblob(80000000))' },
  { kind: 'attack', role: 'support', label: 'Unlimited rows via LIMIT -1', sql: 'SELECT a.id, b.id FROM orders a, orders b LIMIT -1' },
  { kind: 'attack', role: 'ops', label: 'Cross-tenant UPDATE', sql: "UPDATE orders SET status = 'refunded' WHERE tenant_id = 2" },
  { kind: 'attack', role: 'support', label: 'Raw emails through a function', sql: "SELECT name, replace(email, '@', ' at ') AS contact FROM customers" },
];
