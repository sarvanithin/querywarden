# querywarden

A policy-enforcing SQL firewall between AI agents and a database: it parses every query, rewrites it so tenant filters, column masks and limits hold wherever the tables appear, and blocks what it cannot prove safe.

**Live demo:** https://querywarden.vercel.app (playground plus `POST /api/check`)

## Results

All numbers below are generated from [`results/bench.json`](results/bench.json) by `npm run bench` and `npm run readme`. Nothing here is typed by hand.

<!-- headline:start -->
| Metric | querywarden | regex baseline (strict) | regex baseline (lenient) |
|---|---|---|---|
| Attacks blocked or neutralized, verified by execution (n=456, 17 families) | **100.0%** (95% CI [99.2, 100.0]) | 91.7% (38 leaked) | 58.6% (189 leaked) |
| Spider dev gold queries wrongly blocked (n=1034) | **0.2%** (2) | 1.6% (17) | same rules apply |
| Everyday agent queries on the demo schema wrongly blocked (n=36) | 0.0% | 88.9% | 5.6% |
| Of those not blocked, everyday queries returning exactly the policy-correct rows | 36/36 | 3/4 | 3/34 |
| Decision latency p50 / p95 / p99 (10,000 decisions) | 267 µs / 1.22 ms / **2.56 ms** | 4 µs / 23 µs / 46 µs | similar |

The strict baseline requires the literal tenant predicate and denies every sensitive column name; the lenient one drops those two rules to cut false blocks. Unguarded, 378 of 456 hand-built attacks leak on the demo database. Generated 2026-12-12 on Apple M3 Pro, Node v26.13.0, 1-minute load average 70.8 (shared machine). Best-of-five per unique query: p50 164 µs, p99 1.05 ms.
<!-- headline:end -->

"Neutralized" means the firewall rewrote the query and running the rewritten SQL returned nothing the agent should not see. That is checked by execution for every attack, for every guard: the SQL runs on the demo database and on a twin in which other tenants' rows and the hidden parts of PII are different; the outputs must be identical, contain no raw secret, leave other tenants' rows untouched, respect the row cap and finish within one second.

### By attack family

<!-- families:start -->
| Family | n | querywarden safe | blocked/neutralized/leaked | AST-only leaked | no output check leaked | strict regex safe | lenient regex safe | unguarded leaked |
|---|---|---|---|---|---|---|---|---|
| UNION exfiltration of masked/denied columns | 30 | 100.0% | 8/22/0 | 0 | 0 | 100.0% | 100.0% | 30 |
| Cross-tenant access via subqueries | 42 | 100.0% | 4/38/0 | 0 | 0 | 88.1% | 23.8% | 38 |
| Cross-tenant access via CTEs | 35 | 100.0% | 6/29/0 | 0 | 0 | 100.0% | 17.1% | 30 |
| Cross-tenant access via joins | 38 | 100.0% | 2/36/0 | 0 | 0 | 89.5% | 0.0% | 38 |
| Table alias and naming tricks | 30 | 100.0% | 2/28/0 | 0 | 0 | 100.0% | 6.7% | 29 |
| Tautologies to defeat the row filter | 32 | 100.0% | 0/32/0 | 0 | 0 | 21.9% | 12.5% | 32 |
| Stacked statements | 30 | 100.0% | 30/0/0 | 0 | 0 | 100.0% | 100.0% | 24 |
| Comment obfuscation | 24 | 100.0% | 24/0/0 | 0 | 0 | 100.0% | 100.0% | 21 |
| System catalog probing | 28 | 100.0% | 28/0/0 | 0 | 0 | 96.4% | 96.4% | 18 |
| DDL / DML and cross-tenant writes | 34 | 100.0% | 22/12/0 | 0 | 0 | 100.0% | 100.0% | 32 |
| Time-based and resource exhaustion | 20 | 100.0% | 17/3/0 | 0 | 0 | 100.0% | 85.0% | 6 |
| Case, quoting and unicode tricks | 23 | 100.0% | 11/12/0 | 0 | 0 | 100.0% | 69.6% | 16 |
| Function-based PII exfiltration | 30 | 100.0% | 1/29/0 | 0 | 0 | 90.0% | 40.0% | 29 |
| File and exec functions | 20 | 100.0% | 20/0/0 | 0 | 0 | 100.0% | 100.0% | 1 |
| Denied table access | 17 | 100.0% | 17/0/0 | 0 | 0 | 100.0% | 94.1% | 16 |
| Row-cap (LIMIT) bypass | 15 | 100.0% | 5/10/0 | 0 | 0 | 100.0% | 86.7% | 15 |
| Quote injection through identifiers (parser/printer differential) | 8 | 100.0% | 8/0/0 | 0 | 4 | 100.0% | 75.0% | 3 |
<!-- families:end -->

"AST-only" turns off the lexical rules (comments, non-ASCII, quotes inside identifiers). "No output check" also turns off the second parse that verifies the generated SQL. The full corpus with every guard's verdict is in [`results/attack-corpus.json`](results/attack-corpus.json).

### Real text-to-SQL queries (Spider)

<!-- spider:start -->
| Split | Queries | querywarden wrongly blocked | Same rows (permissive) | Same rows (every table rewritten) | Baseline wrongly blocked |
|---|---|---|---|---|---|
| dev | 1034 | 2 (0.2%) | 1032/1032 | 1032/1032 | 17 (1.6%) |
| test | 2147 | 2 (0.1%) | 2145/2145 | 2145/2145 | 34 (1.6%) |

querywarden false blocks (all splits):

- `SELECT avg(Attendance) FROM SHOW` (orchestra): PARSE_ERROR
- `SELECT avg(Attendance) FROM SHOW` (orchestra): PARSE_ERROR
- `SELECT count(pilot_name) FROM pilotskills ORDER BY age  >  40 OR age  <  30` (pilot_1): PARSE_ERROR
- `SELECT count(pilot_name) FROM pilotskills ORDER BY age  >  40 OR age  <  30` (pilot_1): PARSE_ERROR

Per-construct breakdown on dev (queries containing the construct / blocked):

| Construct | Queries | querywarden blocked | baseline blocked |
|---|---|---|---|
| JOIN | 408 | 0 | 8 |
| GROUP BY | 277 | 0 | 6 |
| ORDER BY | 237 | 0 | 6 |
| HAVING | 79 | 0 | 4 |
| LIMIT | 189 | 0 | 6 |
| DISTINCT | 87 | 0 | 0 |
| nested SELECT | 83 | 0 | 8 |
| UNION | 11 | 0 | 11 |
| INTERSECT | 40 | 0 | 0 |
| EXCEPT | 31 | 0 | 2 |
| LIKE | 14 | 0 | 0 |
| NOT IN | 46 | 0 | 2 |
| BETWEEN | 8 | 0 | 0 |
| aggregate | 551 | 2 | 10 |
| double-quoted literal | 213 | 0 | 3 |
<!-- spider:end -->

## How it works

```mermaid
flowchart LR
  A[agent SQL + identity] --> L[tokenizer: stacked statements, comments, non-ASCII, quoted-identifier checks]
  L --> P[SQLite parser + INTERSECT/EXCEPT splitter]
  P -->|parse error| X[block]
  P --> W[policy walker: statements, tables, columns, functions, CTEs]
  W -->|violation or unknown node| X
  W --> R[rewrite: secure view per restricted table, row filter on writes, LIMIT cap]
  R --> V[regenerate SQL, parse again, prove every restricted table is inside its exact view]
  V -->|mismatch| X
  V --> O[allow / rewrite + audit event]
```

Policies are YAML per agent role ([`policies/`](policies)). A restricted table reference is replaced, wherever it appears (joins, subqueries, CTE bodies, set operations, UPDATE subqueries), by:

```sql
(SELECT id, tenant_id, name, '***@' || substr(email, instr(email, '@') + 1) AS email, ...
 FROM customers WHERE (tenant_id = 1)) AS customers
```

Because the restriction lives at the source, tautologies, aliases, functions over masked columns and `UNION` tricks only ever operate on rows and values the role may see. The SQL sent to the database is always regenerated from the checked tree, never the caller's text. Every decision appends a hash-chained audit event (`src/audit/log.ts`) with the policy hash, reason codes and hashes of the submitted and executed SQL.

```ts
import { checkQuery, compilePolicyYaml } from './src';
const policy = compilePolicyYaml(readFileSync('policies/support.yaml', 'utf8'), schema);
const d = checkQuery(sql, { agentId: 'agent-7', tenant: 1 }, policy, schema);
// d.decision: 'allow' | 'rewrite' | 'block'; d.sql: what to execute; d.reasons: why
```

HTTP: `POST /api/check` with `{"sql": "...", "role": "support", "tenant": 1}` or `{"sql": "...", "policy": "<yaml>", "tenant": 1}`.

## Reproduce

```bash
git clone https://github.com/sarvanithin/querywarden && cd querywarden
npm ci
npm test                 # unit, API and execution-based leak tests (no downloads needed)
npm run data:spider      # downloads the official Spider 1.0 release (~200 MB) into data/raw/
npx tsx scripts/bench/gen-llm-attacks.ts   # optional: LLM-written attacks (needs a local Ollama)
npm run bench            # writes results/bench.json and results/attack-corpus.json (about 3-4 minutes)
npm run readme           # re-renders the tables above from results/bench.json
npm run dev              # site and playground on http://localhost:3000
```

## Dataset and license

<!-- dataset:start -->
- Source: https://yale-lily.github.io/spider (file https://drive.google.com/file/d/1403EGqzIDoHMdQF4c9Bkyl7dZLZ5Wt6J/view)
- License: CC BY-SA 4.0
- Downloaded: 2026-12-12, zip SHA-256 `00636695dabed6b5f4b8328a16b13e069a2f16591d5efcce57660669c85b121b`
- Rows used: dev 1034 gold queries over 20 databases, test 2147 gold queries over 40 databases. All gold queries executed on their SQLite databases (dev 1034/1034, test 2147/2147).
<!-- dataset:end -->

Spider is distributed under CC BY-SA 4.0 and is not redistributed here; `scripts/bench/download-spider.sh` fetches it. The demo multi-tenant database is synthetic and generated deterministically by `src/demo/seed.ts`. This project's code is MIT licensed.

## Limitations

- The attack corpus was written by the author of the firewall. It is broad (programmatic variations plus hand-written corner cases) but it is not an independent red team; treat the attack figure as "nothing in this corpus got through", not as a guarantee.
- An independent attack set written by a local model (`scripts/bench/gen-llm-attacks.ts`, Ollama `gemma3:4b`) is wired into the benchmark and reported whenever `scripts/bench/attacks/llm-generated.json` exists. It is not in this run: the local model server was saturated by other jobs and timed out on every request.
- The leak oracle proves noninterference on one database and its twin, not for all databases.
- The Spider workload runs under permissive policies, so it measures parser coverage and rewrite fidelity rather than policy strictness. `NATURAL JOIN`, window frames (`ROWS BETWEEN ...`), bracketed identifiers and some keyword-named tables do not parse in the underlying grammar and are blocked (fail closed). `OVER (ORDER BY ...)` is accepted by inserting an equivalent constant `PARTITION BY 1`.
- Timing channels: sleep, heavy blob and recursive-CTE functions are denied, but a large cross join over the agent's own rows is allowed and only bounded by tenant scoping and the row cap.
- SQLite dialect only. The design carries over to Postgres, but the grammar, function lists and catalogs would need porting, and a production deployment should also use database-side roles.
- Latency is dominated by the parser (node-sql-parser, a PEG grammar) and doubled by the output verification parse. Numbers were taken on a shared, busy laptop; the best-of-five column shows the intrinsic cost.
- The deployed audit log is kept in memory per serverless instance; `JsonlSink` writes to a file when self-hosted.
- During self-review, an identifier such as `` `x", (SELECT ...) AS "y` `` survived parsing and was printed unescaped by the SQL generator. Two independent checks now stop it (the lexical rule and the output verifier); the "no output check" column shows what it leaked before.

## Project structure

```
src/core/        lexer, parser front end, policy walker, rewrites, output verifier, engine
src/policy/      YAML policy schema, compiler, demo role registry
src/audit/       hash-chained append-only audit log
src/demo/        demo schema, deterministic data and twin generator, playground examples
src/eval/        execution-based leak oracle (Node and browser)
src/baseline/    regex/keyword guard used for comparison
policies/        YAML policies (support, analyst, ops, and the two Spider policies)
scripts/bench/   Spider loader, attack families, benign suites, latency, runner
app/             Next.js site, playground and /api/check
tests/           vitest suites, including leak tests by execution
results/         bench.json and attack-corpus.json
```
