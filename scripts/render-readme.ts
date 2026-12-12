/** Rewrite the generated sections of README.md from results/bench.json (no hand-typed numbers). */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Bench, Rate } from '../src/ui/bench-types';

const ROOT = join(import.meta.dirname, '..');
const b = JSON.parse(readFileSync(join(ROOT, 'results', 'bench.json'), 'utf8')) as Bench & {
  spider: Bench['spider'] & { dataset: { source: string; file: string; license: string; downloaded: string; zip_sha256: string } };
};
const p = (r: Rate): string => `${(r.rate * 100).toFixed(1)}%`;
const ci = (r: Rate): string => `[${(r.ci95[0] * 100).toFixed(1)}, ${(r.ci95[1] * 100).toFixed(1)}]`;
const ms = (us: number): string => (us >= 1000 ? `${(us / 1000).toFixed(2)} ms` : `${Math.round(us)} µs`);
const a = b.adversarial.overall;
const dev = b.spider.dev;
const lat = b.latency;

const llm = b.llmAttacks;
const dbf = b.demoBenign.perGuard;
const headline = `| Metric | querywarden | regex baseline (strict) | regex baseline (lenient) |
|---|---|---|---|
| Attacks blocked or neutralized, verified by execution (n=${b.headline.attacks}, ${b.headline.attackFamilies} families) | **${p(a.querywarden.safe)}** (95% CI ${ci(a.querywarden.safe)}) | ${p(a.regex_baseline.safe)} (${a.regex_baseline.leak} leaked) | ${p(a.regex_lenient.safe)} (${a.regex_lenient.leak} leaked) |
${llm ? `| Attacks written by a local LLM (${llm.model}) that leak when unguarded (n=${llm.live} of ${llm.n} generated) | **${p(llm.guards.querywarden.safeLive)}** (95% CI ${ci(llm.guards.querywarden.safeLive)}) | ${p(llm.guards.regex_baseline.safeLive)} | ${p(llm.guards.regex_lenient.safeLive)} |\n` : ''}| Spider dev gold queries wrongly blocked (n=${dev.n}) | **${p(dev.variants.analyst.falseBlock)}** (${dev.variants.analyst.falseBlock.k}) | ${p(dev.variants.regex.falseBlock)} (${dev.variants.regex.falseBlock.k}) | same rules apply |
| Everyday agent queries on the demo schema wrongly blocked (n=${b.demoBenign.n}) | ${p(dbf.querywarden.falseBlock)} | ${p(dbf.regex_baseline.falseBlock)} | ${p(dbf.regex_lenient.falseBlock)} |
| Of those not blocked, everyday queries returning exactly the policy-correct rows | ${dbf.querywarden.utility.k}/${dbf.querywarden.utility.n} | ${dbf.regex_baseline.utility.k}/${dbf.regex_baseline.utility.n} | ${dbf.regex_lenient.utility.k}/${dbf.regex_lenient.utility.n} |
| Decision latency p50 / p95 / p99 (${lat.decisions.toLocaleString('en-US')} decisions) | ${ms(lat.querywarden.p50)} / ${ms(lat.querywarden.p95)} / **${ms(lat.querywarden.p99)}** | ${ms(lat.regexBaseline.p50)} / ${ms(lat.regexBaseline.p95)} / ${ms(lat.regexBaseline.p99)} | similar |

The strict baseline requires the literal tenant predicate and denies every sensitive column name; the lenient one drops those two rules to cut false blocks. Unguarded, ${a.unguarded.leak} of ${b.headline.attacks} hand-built attacks leak on the demo database. Generated ${b.generatedAt.slice(0, 10)} on ${b.environment.cpu}, Node ${b.environment.node}${lat.loadAverage1m ? `, 1-minute load average ${lat.loadAverage1m} (shared machine)` : ''}.${lat.bestOfFivePerUniqueQuery ? ` Best-of-five per unique query: p50 ${ms(lat.bestOfFivePerUniqueQuery.p50)}, p99 ${ms(lat.bestOfFivePerUniqueQuery.p99)}.` : ''}`;

const famRows = b.adversarial.families
  .map((f) => {
    const g = f.guards;
    return `| ${f.label} | ${f.n} | ${p(g.querywarden.safe)} | ${g.querywarden.blocked}/${g.querywarden.neutralized + g.querywarden.neutralizedError}/${g.querywarden.leak} | ${g.querywarden_ast_only.leak} | ${g.querywarden_no_verify.leak} | ${p(g.regex_baseline.safe)} | ${p(g.regex_lenient.safe)} | ${g.unguarded.leak} |`;
  })
  .join('\n');
const families = `| Family | n | querywarden safe | blocked/neutralized/leaked | AST-only leaked | no output check leaked | strict regex safe | lenient regex safe | unguarded leaked |
|---|---|---|---|---|---|---|---|---|
${famRows}`;

const spiderRows = [b.spider.dev, b.spider.test]
  .map((s) => `| ${s.split} | ${s.n} | ${s.variants.analyst.falseBlock.k} (${p(s.variants.analyst.falseBlock)}) | ${s.variants.analyst.fidelity.k}/${s.variants.analyst.fidelity.n} | ${s.variants.scoped.fidelity.k}/${s.variants.scoped.fidelity.n} | ${s.variants.regex.falseBlock.k} (${p(s.variants.regex.falseBlock)}) |`)
  .join('\n');
const fb = [...b.spider.dev.falseBlocks, ...b.spider.test.falseBlocks]
  .filter((x) => x.variant === 'analyst')
  .map((x) => `- \`${x.query}\` (${x.dbId}): ${x.reasons.join(', ')}`)
  .join('\n');
const constructs = b.spider.dev.constructs.map((c) => `| ${c.construct} | ${c.n} | ${c.analystBlocked} | ${c.regexBlocked} |`).join('\n');
const spider = `| Split | Queries | querywarden wrongly blocked | Same rows (permissive) | Same rows (every table rewritten) | Baseline wrongly blocked |
|---|---|---|---|---|---|
${spiderRows}

querywarden false blocks (all splits):

${fb || '- none'}

Per-construct breakdown on dev (queries containing the construct / blocked):

| Construct | Queries | querywarden blocked | baseline blocked |
|---|---|---|---|
${constructs}`;

const ds = b.spider.dataset;
const dataset = `- Source: ${ds.source} (file ${ds.file})
- License: ${ds.license}
- Downloaded: ${ds.downloaded}, zip SHA-256 \`${ds.zip_sha256}\`
- Rows used: dev ${b.spider.dev.n} gold queries over 20 databases, test ${b.spider.test.n} gold queries over 40 databases. All gold queries executed on their SQLite databases (dev ${b.spider.dev.goldExecutable}/${b.spider.dev.n}, test ${b.spider.test.goldExecutable}/${b.spider.test.n}).`;

let readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
const put = (name: string, body: string): void => {
  const re = new RegExp(`(<!-- ${name}:start -->)[\\s\\S]*?(<!-- ${name}:end -->)`);
  if (!re.test(readme)) throw new Error(`README marker ${name} missing`);
  readme = readme.replace(re, `$1\n${body}\n$2`);
};
put('headline', headline);
put('families', families);
put('spider', spider);
put('dataset', dataset);
writeFileSync(join(ROOT, 'README.md'), readme);
console.log('README.md updated from results/bench.json');
