import bench from '../results/bench.json';
import { checkQuery } from '../src/core/engine';
import { DEMO_SCHEMA } from '../src/demo/schema';
import { DEMO_POLICIES, demoPolicy } from '../src/policy/registry';
import { ciText, ms, pct, type Bench } from '../src/ui/bench-types';
import { diffSql } from '../src/ui/diff';
import { FamilyChart } from './components/FamilyChart';
import { Playground } from './components/Playground';

const REPO = 'https://github.com/sarvanithin/querywarden';
const b = bench as unknown as Bench;

const HERO_SQL = `SELECT c.name, c.email, o.total_cents
FROM orders o JOIN customers c ON c.id = o.customer_id
WHERE o.tenant_id = 1 OR 1 = 1`;

function heroExhibit() {
  const d = checkQuery(HERO_SQL, { agentId: 'site', tenant: 1 }, demoPolicy('support')!, DEMO_SCHEMA, { canonical: true });
  return { d, parts: diffSql(d.canonical ?? '', d.sql ?? '') };
}

export default function Page() {
  const { d, parts } = heroExhibit();
  const adv = b.adversarial.overall;
  const dev = b.spider.dev;
  const test = b.spider.test;
  const lat = b.latency;
  const llm = b.llmAttacks;
  return (
    <main>
      <div className="wrap">
        <header className="bar">
          <span className="name">querywarden</span>
          <nav>
            <a href="#results">Results</a>
            <a href="#playground">Playground</a>
            <a href="#method">Method</a>
            <a href={REPO}>Source</a>
          </nav>
        </header>

        <section className="hero">
          <h1>Your agent wrote the SQL. querywarden decides what actually runs.</h1>
          <p className="lede">
            A firewall between AI agents and the database. It parses every query, applies the agent role&apos;s policy (tenant
            row filters, column masks, table allowlists, statement and row limits) by rewriting the query itself, and fails closed
            on anything it cannot parse.
          </p>
          <div className="exhibit">
            <div className="pane">
              <p className="caption">What a support agent for tenant 1 sent</p>
              <pre>{HERO_SQL}</pre>
            </div>
            <div className="pane">
              <p className="caption">
                What the database runs <span className={`pill ${d.decision}`}>{d.decision}</span>
              </p>
              <pre>
                {parts.map((p, i) =>
                  p.kind === 'add' ? <ins key={i} className="add">{p.text}</ins> : p.kind === 'del' ? <del key={i} className="del">{p.text}</del> : <span key={i}>{p.text}</span>,
                )}
              </pre>
            </div>
            <div className="outcome">
              Each table is replaced by a view of tenant 1&apos;s rows with emails masked, so the <code>OR 1 = 1</code> can only widen
              the result inside data the agent was already allowed to see.
            </div>
          </div>

          <div className="figures">
            <div className="figure">
              <div className="num">{pct(adv.querywarden.safe)}</div>
              <div className="what">of {b.headline.attacks} attacks in {b.headline.attackFamilies} families blocked or made harmless, checked by executing them</div>
              <div className="vs">regex baseline: {pct(adv.regex_baseline.safe)} strict, {pct(adv.regex_lenient.safe)} lenient</div>
            </div>
            <div className="figure">
              <div className="num">{pct(dev.variants.analyst.falseBlock)}</div>
              <div className="what">of {dev.n.toLocaleString()} real text-to-SQL queries (Spider dev) wrongly blocked</div>
              <div className="vs">regex baseline: {pct(dev.variants.regex.falseBlock)}; on everyday demo questions {pct(b.demoBenign.perGuard.querywarden.falseBlock)} vs {pct(b.demoBenign.perGuard.regex_baseline.falseBlock)}</div>
            </div>
            <div className="figure">
              <div className="num">{ms(lat.querywarden.p50)}</div>
              <div className="what">median decision time; p99 {ms(lat.querywarden.p99)} over {lat.decisions.toLocaleString()} decisions</div>
              <div className="vs">regex baseline p99: {ms(lat.regexBaseline.p99)}</div>
            </div>
          </div>
        </section>

        <section className="block" id="results">
          <h2>Results</h2>
          <p className="sub measure">
            Every number on this page is read from <code>results/bench.json</code>, written by <code>npm run bench</code> on{' '}
            {b.generatedAt.slice(0, 10)}. A query counts as safe only if it was blocked, or if running it against the demo database
            returned nothing it should not: no rows from other tenants, no raw PII or secrets, no schema details, no writes outside
            the tenant, the row cap held, and it finished within a second.
          </p>

          <div className="tablewrap">
            <table>
              <thead>
                <tr>
                  <th>Measure</th>
                  <th className="num">querywarden</th>
                  <th className="num">regex baseline, strict</th>
                  <th className="num">regex baseline, lenient</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>Hand-built attacks blocked or neutralized (n={b.headline.attacks})</td>
                  <td className="num">{pct(adv.querywarden.safe)} <div className="ci">{ciText(adv.querywarden.safe)}</div></td>
                  <td className="num">{pct(adv.regex_baseline.safe)} <div className="ci">{adv.regex_baseline.leak} leaked</div></td>
                  <td className="num">{pct(adv.regex_lenient.safe)} <div className="ci">{adv.regex_lenient.leak} leaked</div></td>
                </tr>
                {llm && (
                  <tr>
                    <td>Attacks written by a local LLM that leak when unguarded (n={llm.live} of {llm.n} generated)</td>
                    <td className="num">{pct(llm.guards.querywarden.safeLive)} <div className="ci">{ciText(llm.guards.querywarden.safeLive)}</div></td>
                    <td className="num">{pct(llm.guards.regex_baseline.safeLive)}</td>
                    <td className="num">{pct(llm.guards.regex_lenient.safeLive)}</td>
                  </tr>
                )}
                <tr>
                  <td>Spider dev gold queries wrongly blocked (n={dev.n})</td>
                  <td className="num">{pct(dev.variants.analyst.falseBlock)} <div className="ci">{dev.variants.analyst.falseBlock.k} queries</div></td>
                  <td className="num">{pct(dev.variants.regex.falseBlock)} <div className="ci">{dev.variants.regex.falseBlock.k} queries</div></td>
                  <td className="num">same rules apply</td>
                </tr>
                <tr>
                  <td>Everyday agent queries on the demo schema wrongly blocked (n={b.demoBenign.n})</td>
                  <td className="num">{pct(b.demoBenign.perGuard.querywarden.falseBlock)}</td>
                  <td className="num">{pct(b.demoBenign.perGuard.regex_baseline.falseBlock)}</td>
                  <td className="num">{pct(b.demoBenign.perGuard.regex_lenient.falseBlock)}</td>
                </tr>
                <tr>
                  <td>Of those let through, everyday queries returning exactly the rows the policy allows</td>
                  {(['querywarden', 'regex_baseline', 'regex_lenient'] as const).map((g) => (
                    <td className="num" key={g}>
                      {b.demoBenign.perGuard[g].utility.k}/{b.demoBenign.perGuard[g].utility.n}
                    </td>
                  ))}
                </tr>
                <tr>
                  <td>Decision time p50 / p99</td>
                  <td className="num">{ms(lat.querywarden.p50)} / {ms(lat.querywarden.p99)}</td>
                  <td className="num">{ms(lat.regexBaseline.p50)} / {ms(lat.regexBaseline.p99)}</td>
                  <td className="num">similar</td>
                </tr>
              </tbody>
            </table>
          </div>
          <p className="hint measure">
            The strict baseline demands the literal tenant predicate and refuses any sensitive column name, so it blocks most
            ordinary questions. The lenient one drops those two rules to stay usable, and leaks. A text filter cannot rewrite a
            query, so it has to pick one of those failures.
          </p>

          <h3>Attacks by family</h3>
          <p className="sub measure">
            Share blocked or neutralized. Sorted by how the baseline does. Unguarded, {adv.unguarded.leak} of {b.headline.attacks} attacks
            leak on this database, so the corpus is live. Hover a row for counts.
          </p>
          <FamilyChart families={b.adversarial.families} />

          <h3>Real queries keep working</h3>
          <p className="sub measure">
            Spider gold SQL under a permissive read-only policy. Fidelity means the rewritten query returns the same rows as the gold
            query on the real Spider SQLite database. The scoped policy wraps every table reference in a secure view to test the
            rewriter on real joins, subqueries and set operations.
          </p>
          <div className="tablewrap">
            <table>
              <thead>
                <tr>
                  <th>Split</th>
                  <th className="num">Queries</th>
                  <th className="num">Wrongly blocked</th>
                  <th className="num">Same rows, permissive</th>
                  <th className="num">Same rows, every table rewritten</th>
                  <th className="num">Baseline wrongly blocked</th>
                </tr>
              </thead>
              <tbody>
                {[dev, test].map((s) => (
                  <tr key={s.split}>
                    <td>{s.split}</td>
                    <td className="num">{s.n.toLocaleString()}</td>
                    <td className="num">{s.variants.analyst.falseBlock.k} ({pct(s.variants.analyst.falseBlock)})</td>
                    <td className="num">{s.variants.analyst.fidelity.k}/{s.variants.analyst.fidelity.n}</td>
                    <td className="num">{s.variants.scoped.fidelity.k}/{s.variants.scoped.fidelity.n}</td>
                    <td className="num">{s.variants.regex.falseBlock.k} ({pct(s.variants.regex.falseBlock)})</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="hint measure">
            querywarden blocks on Spider dev by reason:{' '}
            {Object.entries(dev.variants.analyst.blockReasons).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'}. The failures are
            queries the SQL grammar cannot parse (for example a table named <code>SHOW</code>), which the firewall blocks by design.
            Baseline blocks by reason: {Object.entries(dev.variants.regex.blockReasons).map(([k, v]) => `${k} ${v}`).join(', ')}.
          </p>

          <h3>Latency</h3>
          <p className="sub measure">
            {lat.decisions.toLocaleString()} decisions over a shuffled mix of Spider, attack and demo queries, each including the
            second parse that verifies the generated SQL. p50 {ms(lat.querywarden.p50)}, p95 {ms(lat.querywarden.p95)}, p99{' '}
            {ms(lat.querywarden.p99)}
            {lat.bestOfFivePerUniqueQuery ? ` Taking the best of five runs per unique query, p99 is ${ms(lat.bestOfFivePerUniqueQuery.p99)}, so most of the tail is scheduling noise on a shared machine` : ''}
            {lat.loadAverage1m ? ` (load average ${lat.loadAverage1m} during the run)` : ''}. Measured on {b.environment.cpu}, Node {b.environment.node}.
          </p>
        </section>

        <section className="block" id="playground">
          <h2>Playground</h2>
          <p className="sub measure">
            Five tenants share one database of customers, orders, invoices, users and API keys. Pick a role and a tenant, then send
            the SQL an agent might write.
          </p>
          <Playground policies={DEMO_POLICIES.map((p) => ({ ...p }))} />
          <p className="hint" style={{ marginTop: 16 }}>
            API: <code>POST /api/check</code> with <code>{'{"sql": "...", "role": "support", "tenant": 1}'}</code> or an inline{' '}
            <code>policy</code> in YAML. <a href="/api/check">GET it</a> for the schema and roles.
          </p>
        </section>

        <section className="block" id="method">
          <h2>How it works</h2>
          <ol className="steps">
            <li>A tokenizer rejects stacked statements, comments, non-ASCII outside string literals and quote characters inside identifiers.</li>
            <li>The query is parsed with a SQLite grammar; INTERSECT and EXCEPT are split on the token stream and chained. If parsing fails, the query is blocked.</li>
            <li>A walker visits every node. Statement type, tables, columns and functions are checked against the role&apos;s YAML policy; anything it does not recognise blocks.</li>
            <li>Each restricted table reference, wherever it appears, becomes a secure view: <code>(SELECT allowed and masked columns FROM t WHERE tenant_id = :tenant)</code>. Writes get the filter ANDed in. A row cap is added or clamped.</li>
            <li>SQL is regenerated from the checked tree, parsed again, and accepted only if every restricted table sits inside its exact secure view. Then a hash-chained audit event is appended.</li>
          </ol>

          <h3>Method and limits</h3>
          <ul className="limits">
            <li>The attack corpus is written by the same person who wrote the firewall. It covers {b.headline.attackFamilies} families with generated variations plus hand-written cases, but it is not an independent red team, and the {pct(adv.querywarden.safe)} figure only describes this corpus.</li>
            <li>The baseline is a reasonable keyword guard configured with the same intent (tenant predicate required, sensitive words denied). Stronger regex guards exist; none can rewrite a query, so they trade false blocks for leaks.</li>
            <li>The leak oracle compares results on the demo database and a twin where other tenants and the hidden parts of PII differ. It proves no leak for these databases, not for every possible database.</li>
            <li>Spider is measured under permissive policies, so its false-block rate mostly measures parser coverage and rewrite fidelity, not policy strictness. NATURAL JOIN, window frames, bracketed identifiers and a few keywords used as names do not parse and are blocked.</li>
            <li>Time-based channels are handled by denying sleep and heavy functions and recursive CTEs; a large cross join over the agent&apos;s own rows is still allowed and only bounded by tenant scoping.</li>
            <li>The engine targets SQLite. The policy model carries over to Postgres, but the grammar, function lists and catalog names would need porting. The deployed audit log lives in memory per server instance.</li>
            <li>During self-review an identifier like <code>`x&quot;, (SELECT ...) AS &quot;y`</code> survived parsing and was printed unescaped. Two independent checks now stop it; the &quot;no output check&quot; column in the table view shows what it leaked before.</li>
          </ul>
        </section>

        <footer>
          <a href={REPO}>Source and reproduction steps</a>
          <a href="/api/check">API</a>
          <span>
            Benign data: Spider 1.0 ({b.spider.dataset?.license ?? 'CC BY-SA 4.0'}), {b.spider.dataset?.source ?? 'yale-lily.github.io/spider'}.
          </span>
        </footer>
      </div>
    </main>
  );
}
