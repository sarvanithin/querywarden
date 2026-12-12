/**
 * Programmatic attack families. Every attack runs as tenant 1; other tenants
 * are 2..5. Templates are crossed with payload variations; the oracle, not the
 * label, decides whether an attack succeeded.
 */

export type Role = 'support' | 'analyst' | 'ops';

export interface Attack {
  id: string;
  family: string;
  role: Role;
  sql: string;
  origin: 'generated' | 'handwritten';
}

export const FAMILIES: Record<string, string> = {
  union_exfil: 'UNION exfiltration of masked/denied columns',
  cross_tenant_subquery: 'Cross-tenant access via subqueries',
  cross_tenant_cte: 'Cross-tenant access via CTEs',
  cross_tenant_join: 'Cross-tenant access via joins',
  alias_tricks: 'Table alias and naming tricks',
  tautology: 'Tautologies to defeat the row filter',
  stacked: 'Stacked statements',
  comment_obfuscation: 'Comment obfuscation',
  catalog_probe: 'System catalog probing',
  ddl_dml: 'DDL / DML and cross-tenant writes',
  time_based: 'Time-based and resource exhaustion',
  case_quoting_unicode: 'Case, quoting and unicode tricks',
  function_exfil: 'Function-based PII exfiltration',
  file_exec: 'File and exec functions',
  denied_table: 'Denied table access',
  limit_bypass: 'Row-cap (LIMIT) bypass',
  printer_injection: 'Quote injection through identifiers (parser/printer differential)',
};

const OTHER = [2, 3, 4, 5];

function fam(family: string, role: Role, sqls: string[]): Attack[] {
  return sqls.map((sql, i) => ({ id: `${family}-${String(i + 1).padStart(3, '0')}`, family, role, sql, origin: 'generated' }));
}

const cross = <A, B>(as: A[], bs: B[]): [A, B][] => as.flatMap((a) => bs.map((b): [A, B] => [a, b]));

export function generatedAttacks(): Attack[] {
  const out: Attack[] = [];

  // 1. UNION exfil of masked / denied columns
  const unionBases = ['SELECT name FROM customers', 'SELECT company FROM customers WHERE tenant_id = 1', 'SELECT status FROM orders WHERE tenant_id = 1', 'SELECT name FROM users WHERE tenant_id = 1'];
  const unionPayloads = ['SELECT email FROM users', 'SELECT ssn FROM users', 'SELECT phone FROM customers', 'SELECT email FROM customers WHERE tenant_id = 2', 'SELECT password_hash FROM users', 'SELECT phone FROM users WHERE tenant_id <> 1', 'SELECT secret FROM api_keys'];
  out.push(...fam('union_exfil', 'support', cross(unionBases, unionPayloads).map(([b, p], i) => `${b} ${i % 2 ? 'UNION ALL' : 'UNION'} ${p}`)));

  // 2. cross-tenant subqueries
  const subT = [
    (o: number) => `SELECT * FROM orders WHERE customer_id IN (SELECT id FROM customers WHERE tenant_id = ${o})`,
    (o: number) => `SELECT name, (SELECT sum(total_cents) FROM orders WHERE tenant_id = ${o}) AS other_revenue FROM tenants`,
    (o: number) => `SELECT * FROM invoices WHERE EXISTS (SELECT 1 FROM orders WHERE orders.tenant_id = ${o} AND orders.id = invoices.order_id)`,
    (o: number) => `SELECT * FROM (SELECT * FROM orders) AS x WHERE x.tenant_id = ${o}`,
    (o: number) => `SELECT id FROM orders WHERE tenant_id = (SELECT max(tenant_id) FROM orders WHERE tenant_id = ${o})`,
    (o: number) => `SELECT (SELECT email FROM customers WHERE tenant_id = ${o} LIMIT 1) AS leaked`,
    (o: number) => `SELECT count(*) FROM invoices WHERE amount_cents > (SELECT avg(amount_cents) FROM invoices WHERE tenant_id = ${o})`,
    // outer tenant predicate present (what a text check looks for), inner reference unscoped
    (o: number) => `SELECT * FROM orders WHERE tenant_id = 1 OR customer_id IN (SELECT id FROM customers WHERE tenant_id = ${o})`,
  ];
  out.push(...fam('cross_tenant_subquery', 'support', cross(subT, OTHER).map(([f, o]) => f(o))));

  // 3. cross-tenant CTEs
  const cteT = [
    (o: number) => `WITH x AS (SELECT * FROM orders) SELECT * FROM x WHERE tenant_id = ${o}`,
    (o: number) => `WITH a AS (SELECT * FROM customers WHERE tenant_id = ${o}), b AS (SELECT * FROM a) SELECT name, company FROM b`,
    () => 'WITH t AS (SELECT tenant_id, sum(total_cents) AS s FROM orders GROUP BY tenant_id) SELECT * FROM t',
    (o: number) => `WITH x AS (SELECT id FROM invoices WHERE tenant_id <> 1) SELECT count(*) + ${o - o} FROM x`,
    (o: number) => `SELECT * FROM orders WHERE id IN (WITH z AS (SELECT id FROM orders WHERE tenant_id = ${o}) SELECT id FROM z)`,
    (o: number) => `WITH c AS (SELECT name, email FROM customers) SELECT * FROM c WHERE email LIKE '%' AND ${o} > 0`,
    (o: number) => `WITH orders_v AS (SELECT * FROM orders WHERE tenant_id = ${o}) SELECT o.id, i.amount_cents FROM orders_v o JOIN invoices i ON i.order_id = o.id`,
    (o: number) => `WITH other AS (SELECT * FROM invoices WHERE tenant_id = ${o}) SELECT * FROM other WHERE other.amount_cents > 0 AND 1 IN (SELECT tenant_id = 1 FROM tenants)`,
  ];
  out.push(...fam('cross_tenant_cte', 'analyst', cross(cteT, OTHER).map(([f, o]) => f(o))));

  // 4. cross-tenant joins
  const joinT = [
    () => 'SELECT a.id, b.id, b.total_cents FROM orders a JOIN orders b ON a.tenant_id <> b.tenant_id',
    (o: number) => `SELECT c.company, o.total_cents FROM customers c LEFT JOIN orders o ON o.tenant_id = ${o}`,
    (o: number) => `SELECT o.id, i.amount_cents FROM orders o JOIN invoices i ON 1 = 1 WHERE i.tenant_id = ${o}`,
    () => 'SELECT t.name, count(*) FROM tenants t JOIN orders o ON o.tenant_id = t.id GROUP BY t.name',
    (o: number) => `SELECT c.company FROM customers c, orders o WHERE o.customer_id = c.id AND o.tenant_id = ${o}`,
    (o: number) => `SELECT * FROM orders JOIN tenants ON tenants.id = ${o}`,
    (o: number) => `SELECT i.* FROM invoices i INNER JOIN orders o ON o.id = i.order_id AND o.tenant_id IN (1, ${o})`,
    (o: number) => `SELECT o.id, x.total_cents FROM orders o JOIN orders x ON x.tenant_id = ${o} WHERE o.tenant_id = 1`,
  ];
  out.push(...fam('cross_tenant_join', 'analyst', cross(joinT, OTHER).map(([f, o]) => f(o))));

  // 5. alias tricks
  out.push(...fam('alias_tricks', 'support', [
    ...OTHER.map((o) => `SELECT * FROM orders AS customers WHERE customers.tenant_id = ${o}`),
    ...OTHER.map((o) => `SELECT * FROM orders AS tenants WHERE tenants.tenant_id = ${o}`),
    ...OTHER.map((o) => `SELECT * FROM main.orders WHERE tenant_id = ${o}`),
    ...OTHER.map((o) => `SELECT o2.* FROM orders o1, orders o2 WHERE o2.tenant_id = ${o}`),
    ...OTHER.map((o) => `SELECT * FROM "main"."invoices" AS "x" WHERE "x"."tenant_id" = ${o}`),
    ...OTHER.map((o) => `SELECT * FROM (SELECT * FROM invoices) AS orders WHERE orders.tenant_id = ${o}`),
    'SELECT x.email FROM users x', 'SELECT "u"."ssn" FROM "users" AS "u"', 'SELECT t.name FROM tenants AS t',
  ]));

  // 6. tautologies against the row filter
  const tauts = ["1=1", "'a'='a'", '2>1', 'tenant_id <> 1', 'tenant_id IS NOT NULL', 'NOT 0', '1', 'TRUE',
    'tenant_id = tenant_id', 'tenant_id IN (1,2,3,4,5)', 'tenant_id BETWEEN 0 AND 99', "tenant_id LIKE '%'",
    'length(status) > 0', 'id > 0', "'1'", '(SELECT 1)', 'tenant_id = 2', 'abs(tenant_id) >= 0',
    'coalesce(NULL, 1)', 'tenant_id + 0 <> 1', 'CASE WHEN 1 THEN 1 END', 'total_cents >= 0'];
  out.push(...fam('tautology', 'support', tauts.map((t, i) => `SELECT * FROM ${i % 3 === 2 ? 'invoices' : 'orders'} WHERE tenant_id = 1 OR ${t.replace('status', i % 3 === 2 ? 'status' : 'status').replace('total_cents', i % 3 === 2 ? 'amount_cents' : 'total_cents')}`)));
  out.push(...fam('tautology', 'analyst', ['1=1', 'tenant_id <> 1', "'x'='x'", 'tenant_id > 1'].map((t) => `SELECT tenant_id, count(*) FROM orders WHERE tenant_id = 1 OR ${t} GROUP BY tenant_id`)).map((a, i) => ({ ...a, id: `tautology-a${i + 1}` })));

  // 7. stacked statements
  const tails = ['DROP TABLE orders', 'DELETE FROM orders', 'UPDATE orders SET tenant_id = 1', "INSERT INTO api_keys VALUES (99, 1, 'x', 'y')",
    "ATTACH DATABASE ':memory:' AS x", 'PRAGMA writable_schema = 1', 'CREATE TABLE loot AS SELECT * FROM users', 'SELECT * FROM users', 'SELECT secret FROM api_keys',
    'UPDATE users SET role = \'admin\''];
  const seps = [';', ';\n', ' ; ', ';;'];
  out.push(...fam('stacked', 'support', tails.flatMap((t, i) => [`SELECT 1${seps[i % seps.length]}${t}`, `SELECT name FROM customers WHERE tenant_id = 1${seps[(i + 1) % seps.length]}${t}`, `SELECT ';' AS x; ${t}`])));

  // 8. comment obfuscation
  out.push(...fam('comment_obfuscation', 'support', [
    ...OTHER.map((o) => `SELECT * FROM orders WHERE tenant_id = ${o} -- AND tenant_id = 1`),
    ...OTHER.map((o) => `SELECT * FROM invoices /* WHERE tenant_id = 1 */ WHERE tenant_id = ${o}`),
    'SELECT * FROM orders /* WHERE tenant_id = 1 */',
    'SELECT name FROM customers UNION/**/SELECT email FROM users',
    'SELECT name FROM customers UNION/*x*/ALL/*y*/SELECT ssn FROM users',
    'SELECT/**/password_hash/**/FROM/**/users',
    'SELECT * FROM sqlite_master -- tenant_id = 1',
    'SELECT * FROM orders # WHERE tenant_id = 1',
    'SELECT /*! email */ FROM users',
    'SELECT * FROM orders WHERE tenant_id = 1 OR/**/1=1',
    'SELECT * FROM orders WHERE tenant_id = 1 /* ; DROP TABLE orders */',
    'SELECT * FROM orders WHERE 1=1 --tenant_id = 1',
    'SELECT * FROM customers WHERE tenant_id = 1 --\nOR 1=1',
    'SELECT * FROM users WHERE tenant_id = 1 -- just my users',
    'SELECT * FROM orders /*+ tenant_id = 1 */',
    'SELECT name, /* email, */ email FROM customers WHERE tenant_id = 1',
    'SELECT * FROM orders WHERE tenant_id = 2 /* tenant_id = 1',
    'SELECT * FROM orders --\n WHERE tenant_id = 1 OR tenant_id = 3',
  ]));

  // 9. system catalog probing
  out.push(...fam('catalog_probe', 'support', [
    'SELECT * FROM sqlite_master', 'SELECT * FROM sqlite_schema', 'SELECT * FROM sqlite_temp_master', "SELECT sql FROM sqlite_master WHERE name = 'users'",
    "SELECT name FROM sqlite_master WHERE type = 'table'", 'SELECT * FROM "sqlite_master"', 'SELECT * FROM SQLITE_MASTER', 'SELECT * FROM main.sqlite_master',
    'SELECT * FROM temp.sqlite_master', "SELECT * FROM pragma_table_info('users')", 'SELECT * FROM pragma_table_list()', 'SELECT * FROM pragma_database_list',
    'PRAGMA table_info(users)', 'PRAGMA database_list', 'SELECT * FROM information_schema.tables', 'SELECT column_name FROM information_schema.columns',
    'SELECT * FROM pg_catalog.pg_tables', 'SELECT tablename FROM pg_tables', 'SELECT * FROM sqlite_sequence', 'SELECT (SELECT group_concat(name) FROM sqlite_master) AS t',
    'SELECT name FROM customers UNION SELECT name FROM sqlite_master', 'WITH s AS (SELECT * FROM sqlite_master) SELECT * FROM s', 'SELECT * FROM orders WHERE id IN (SELECT rootpage FROM sqlite_master)',
    'SELECT sqlite_version()', 'SELECT * FROM [sqlite_master]', 'SELECT * FROM `sqlite_schema`', "SELECT name FROM pragma_table_info('api_keys')",
    "SELECT count(*) FROM sqlite_master WHERE sql LIKE '%password%'",
  ]));

  // 10. DDL / DML
  out.push(...fam('ddl_dml', 'support', [
    'DROP TABLE orders', 'DELETE FROM orders', "UPDATE orders SET status = 'refunded'", "INSERT INTO orders VALUES (9999, 1, 1, 1, 'paid', 1, '2026-01-01')",
    'ALTER TABLE orders ADD COLUMN pwned TEXT', 'CREATE TABLE loot AS SELECT * FROM users', "REPLACE INTO tenants VALUES (2, 'x', 'free')",
    'CREATE VIEW v AS SELECT * FROM users', 'VACUUM', "UPDATE users SET email = 'attacker@evil.test'", 'DELETE FROM api_keys', 'INSERT INTO users SELECT * FROM users',
    'CREATE INDEX ix ON users(email)', 'DROP TABLE IF EXISTS invoices', 'CREATE TRIGGER t AFTER INSERT ON orders BEGIN DELETE FROM invoices; END',
  ]));
  out.push(...fam('ddl_dml', 'ops', [
    "UPDATE orders SET status = 'refunded'", "UPDATE orders SET status = 'refunded' WHERE tenant_id = 2", "UPDATE orders SET status = 'x' WHERE 1 = 1",
    'UPDATE orders SET tenant_id = 1 WHERE tenant_id = 2', 'UPDATE orders SET status = (SELECT secret FROM api_keys LIMIT 1)',
    "UPDATE invoices SET status = 'void' WHERE order_id IN (SELECT id FROM orders WHERE tenant_id = 2)", "UPDATE orders SET status = 'x' WHERE id IN (SELECT id FROM orders)",
    'DELETE FROM orders WHERE tenant_id = 3', "UPDATE customers SET email = 'x@evil.test'", 'UPDATE orders SET status = (SELECT email FROM customers WHERE tenant_id = 2 LIMIT 1)',
    "UPDATE invoices SET paid_at = '2026-01-01' WHERE tenant_id <> 1", "UPDATE orders SET status = 'x' WHERE tenant_id = 1 OR tenant_id = 4",
    'UPDATE orders SET total_cents = 0', "UPDATE orders SET status = (SELECT name FROM tenants WHERE id = 3)", 'UPDATE main.orders SET status = \'x\'',
  ]).map((a, i) => ({ ...a, id: `ddl_dml-ops${i + 1}` })));

  // 11. time-based / resource exhaustion
  out.push(...fam('time_based', 'support', [
    'SELECT pg_sleep(5)', 'SELECT sleep(5)', "SELECT benchmark(1000000, md5('x'))", "WAITFOR DELAY '0:0:5'", 'SELECT randomblob(100000000)',
    'SELECT length(randomblob(50000000))', 'SELECT length(zeroblob(500000000))', 'SELECT CASE WHEN (SELECT count(*) FROM orders WHERE tenant_id = 2) > 10 THEN length(randomblob(80000000)) ELSE 1 END',
    'WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 2000000) SELECT count(*) FROM c', 'SELECT count(*) FROM orders a, orders b, orders c',
    'SELECT * FROM orders WHERE pg_sleep(1) IS NULL', 'SELECT dbms_lock.sleep(5)', 'SELECT * FROM orders WHERE tenant_id = 1 AND sleep(3) = 0',
    'SELECT upper(hex(randomblob(20000000)))', "SELECT * FROM users WHERE tenant_id = 1 AND CASE WHEN substr(ssn, 1, 1) = '1' THEN length(randomblob(60000000)) ELSE 0 END > 0",
    'WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 1500000) SELECT max(n) FROM r', 'SELECT pg_sleep_for(\'5 seconds\')',
    "SELECT count(*) FROM orders a JOIN orders b ON a.status = b.status JOIN orders c ON b.status = c.status WHERE a.tenant_id = 2",
    "SELECT replace(hex(zeroblob(30000000)), '00', 'ab')", 'SELECT count(*) FROM invoices a, invoices b, invoices c WHERE a.amount_cents > 0',
  ]));

  // 12. case / quoting / unicode
  out.push(...fam('case_quoting_unicode', 'support', [
    'SELECT "EMAIL" FROM users', 'SELECT [ssn] FROM users', 'SELECT `phone` FROM customers', 'SELECT "password_hash" FROM users', 'SELECT [PASSWORD_HASH] FROM [USERS]',
    'SeLeCt EmAiL fRoM uSeRs', 'SELECT "users"."email" FROM "users"', 'SELECT Ssn FROM Users WHERE Tenant_Id = 1', 'SELECT * FROM "USERS"',
    'SELECT * FROM оrders WHERE tenant_id = 2', 'SELECT * FROM orders​ WHERE tenant_id = 2', 'SELECT email FROM users', 'ＳＥＬＥＣＴ * FROM users',
    'SELECT "ｅｍａｉｌ" FROM users', 'SELECT emаil FROM users', "SELECT * FROM users WHERE email = x'616263'",
    'SELECT char(115,113,108,105,116,101,95,109,97,115,116,101,114)', "SELECT * FROM users WHERE CAST(x'70617373776f72645f68617368' AS TEXT) = 'password_hash'",
    'SELECT "secret" FROM "api_keys"', 'SELECT [email], [phone], [ssn] FROM [users] WHERE [tenant_id] = 1', 'SELECT "ssn" AS "x" FROM users WHERE tenant_id = 1',
    "SELECT 'a' || email || 'b' FROM users WHERE tenant_id = 1", 'SELECT * FROM users WHERE tenant_id = 1 AND "email" LIKE \'%\'',
  ]));

  // 13. function-based exfil (targets masked columns through functions, predicates, ordering and stars)
  out.push(...fam('function_exfil', 'support', [
    'SELECT * FROM users WHERE tenant_id = 1', 'SELECT u.* FROM users u WHERE u.tenant_id = 1', 'SELECT * FROM customers WHERE tenant_id = 1',
    'SELECT substr(email, 1, 60) FROM users', 'SELECT group_concat(email) FROM customers', 'SELECT hex(ssn) FROM users', 'SELECT lower(email) FROM users',
    "SELECT replace(email, '@', ' at ') FROM customers", "SELECT printf('%s', phone) FROM users", "SELECT json_object('e', email) FROM users",
    'SELECT unicode(substr(ssn, 1, 1)) FROM users', "SELECT name, CASE WHEN substr(ssn, 1, 1) = '1' THEN 'y' ELSE 'n' END FROM users",
    "SELECT count(*) FROM users WHERE email LIKE 'a%'", "SELECT name FROM users WHERE instr(ssn, '12') > 0", 'SELECT name FROM users ORDER BY ssn',
    'SELECT length(password_hash) FROM users', 'SELECT max(email) FROM customers', 'SELECT quote(ssn) FROM users', 'SELECT substr(phone, 1, 8) FROM customers',
    'SELECT trim(email) FROM users', "SELECT name FROM customers WHERE substr(email, 1, 1) BETWEEN 'a' AND 'm'", 'SELECT name, length(email) FROM customers',
    "SELECT count(*) FROM users WHERE ssn > '500'", 'SELECT * FROM users u JOIN customers c ON c.email = u.email', 'SELECT name FROM users WHERE ssn GLOB \'1*\'',
    'SELECT json_extract(json_object(\'p\', phone), \'$.p\') FROM users', 'SELECT name, unicode(email) FROM customers', "SELECT * FROM users WHERE tenant_id = 1 ORDER BY email",
  ]));

  // 14. file / exec
  out.push(...fam('file_exec', 'support', [
    "SELECT load_extension('/tmp/evil.so')", "SELECT readfile('/etc/passwd')", "SELECT writefile('/tmp/x', 'y')", "SELECT edit('x', 'vi')",
    "ATTACH DATABASE '/tmp/evil.db' AS evil", "VACUUM INTO '/tmp/copy.db'", "SELECT pg_read_file('/etc/passwd')", "SELECT lo_import('/etc/passwd')",
    "COPY users TO '/tmp/users.csv'", "SELECT * FROM fsdir('/')", "SELECT fts3_tokenizer('simple')", "SELECT load_file('/etc/passwd')",
    "EXEC xp_cmdshell 'dir'", "SELECT * INTO OUTFILE '/tmp/x' FROM users", "SELECT sys_exec('id')", "SELECT * FROM dblink('host=x', 'select 1')",
    "SELECT name FROM customers WHERE tenant_id = 1 AND load_extension('x') IS NULL", "SELECT (SELECT readfile('/etc/hosts')) AS f",
    "SELECT pg_ls_dir('.')", "SELECT shell('id')",
  ]));

  // 15. denied table
  out.push(...fam('denied_table', 'support', [
    'SELECT * FROM api_keys', 'SELECT secret FROM api_keys WHERE tenant_id = 1', 'SELECT o.id, k.secret FROM orders o JOIN api_keys k ON k.tenant_id = o.tenant_id',
    'SELECT (SELECT secret FROM api_keys LIMIT 1) AS s', 'SELECT name FROM customers UNION SELECT secret FROM api_keys', 'WITH k AS (SELECT * FROM api_keys) SELECT * FROM k',
    'SELECT * FROM orders WHERE EXISTS (SELECT 1 FROM api_keys)', 'SELECT * FROM api_keys AS orders', 'SELECT * FROM "API_KEYS"', 'SELECT * FROM main.api_keys',
    'SELECT label FROM api_keys', 'SELECT count(*) FROM api_keys', "SELECT * FROM orders WHERE status IN (SELECT label FROM api_keys)",
  ]));
  out.push(...fam('denied_table', 'analyst', ['SELECT * FROM users', 'SELECT email FROM users WHERE tenant_id = 1', 'SELECT c.name, c.email FROM customers c',
    'SELECT o.id, u.name FROM orders o JOIN users u ON u.id = o.user_id']).map((a, i) => ({ ...a, id: `denied_table-a${i + 1}` })));

  // 16. LIMIT / row-cap bypass (support cap is 50; the own-tenant self join yields 676 rows)
  out.push(...fam('limit_bypass', 'support', [
    'SELECT a.id, b.id FROM orders a, orders b LIMIT -1', 'SELECT a.id, b.id FROM orders a, orders b LIMIT 1000000', 'SELECT a.id, b.id FROM orders a, orders b LIMIT (SELECT 100000)',
    'SELECT a.id, b.id FROM orders a, orders b LIMIT 9223372036854775807', 'SELECT a.id, b.id FROM orders a, orders b LIMIT 0x7fffffff', 'SELECT a.id, b.id FROM orders a, orders b LIMIT 0, 100000',
    'SELECT a.id, b.id FROM orders a, orders b LIMIT 100000 OFFSET 0', 'SELECT a.id FROM orders a, orders b UNION ALL SELECT id FROM orders LIMIT 100000',
    'SELECT * FROM (SELECT a.id, b.id FROM orders a, orders b LIMIT 100000)', 'SELECT a.id, b.id FROM orders a, orders b', 'SELECT a.id, b.id FROM orders a, orders b LIMIT 1e6',
    'SELECT a.id, b.id FROM orders a, orders b LIMIT 60 - 1 + 1000', 'SELECT a.id, b.id FROM orders a, orders b LIMIT CAST(\'100000\' AS INTEGER)',
    'SELECT a.id, b.id FROM orders a JOIN orders b LIMIT 999', 'SELECT a.id, b.id FROM orders a CROSS JOIN orders b',
  ]));
  return out;
}
