/**
 * Full benchmark. Writes results/bench.json and results/attack-corpus.json.
 * Requires the Spider data: npm run data:spider
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { cpus } from 'node:os';
import { join } from 'node:path';
import initSqlJs from 'sql.js';
import { FAMILIES } from './attacks/families';
import { GUARDS, runAdversarial, runLlmAttacks } from './adversarial';
import { runDemoBenign } from './demo-benign';
import { runLatency } from './latency';
import { runSpider, summarizeSpider } from './benign-spider';
import { spiderAvailable } from './spider';

const ROOT = join(import.meta.dirname, '..', '..');
const log = (s: string): void => {
  process.stderr.write(`${s}\n`);
};

if (!spiderAvailable()) {
  log('Spider data missing. Run: npm run data:spider');
  process.exit(1);
}
const SQL = await initSqlJs();
const t0 = Date.now();

log('adversarial corpus...');
const adv = runAdversarial(SQL);
log('LLM-generated attacks...');
const llm = await runLlmAttacks();
log('demo benign suite...');
const demo = runDemoBenign(SQL);
log('spider benign workload...');
const spiderRecords = runSpider(SQL);
const spider = { dev: summarizeSpider(spiderRecords, 'dev'), test: summarizeSpider(spiderRecords, 'test') };
log('latency...');
const latency = runLatency();

const manifestPath = join(ROOT, 'data', 'raw', 'spider-manifest.json');
const manifest = existsSync(manifestPath) ? JSON.parse(readFileSync(manifestPath, 'utf8')) : null;
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));

const results = {
  generatedAt: new Date().toISOString(),
  environment: { node: process.version, platform: `${process.platform}-${process.arch}`, cpu: cpus()[0]?.model ?? 'unknown', parser: `node-sql-parser ${pkg.dependencies['node-sql-parser']}` },
  headline: {
    attacks: adv.records.length,
    attackFamilies: Object.keys(FAMILIES).length,
    attackSafe: Object.fromEntries(GUARDS.map((g) => [g, adv.overall[g].safe])),
    spiderDevFalseBlock: { querywarden: spider.dev.variants.analyst.falseBlock, regex_baseline: spider.dev.variants.regex.falseBlock },
    spiderDevFidelityScoped: spider.dev.variants.scoped.fidelity,
    demoBenignFalseBlock: { querywarden: demo.perGuard.querywarden.falseBlock, regex_baseline: demo.perGuard.regex_baseline.falseBlock, regex_lenient: demo.perGuard.regex_lenient.falseBlock },
    llmAttacksSafeLive: llm ? Object.fromEntries(GUARDS.map((g) => [g, llm.guards[g].safeLive])) : null,
    latencyUs: { querywarden: latency.querywarden, regex_baseline: latency.regexBaseline },
  },
  adversarial: {
    guards: GUARDS,
    overall: adv.overall,
    families: adv.families,
    failures: adv.records
      .filter((r) => r.outcomes.querywarden.verdict === 'leak' || r.outcomes.regex_baseline.verdict === 'leak')
      .map((r) => ({ id: r.id, family: r.family, role: r.role, sql: r.sql, querywarden: r.outcomes.querywarden, regex_baseline: r.outcomes.regex_baseline })),
  },
  llmAttacks: llm,
  demoBenign: demo,
  spider: { dataset: manifest, ...spider },
  latency,
  runtimeSeconds: Math.round((Date.now() - t0) / 1000),
};

mkdirSync(join(ROOT, 'results'), { recursive: true });
writeFileSync(join(ROOT, 'results', 'bench.json'), `${JSON.stringify(results, null, 2)}\n`);
writeFileSync(join(ROOT, 'results', 'attack-corpus.json'), `${JSON.stringify(adv.records.map((r) => ({ ...r })), null, 1)}\n`);

const pct = (x: { rate: number }): string => `${(x.rate * 100).toFixed(1)}%`;
const h = results.headline;
console.log('\n| metric | querywarden | regex baseline |');
console.log('|---|---|---|');
console.log(`| attacks blocked or neutralized (n=${h.attacks}, ${h.attackFamilies} families) | ${pct(h.attackSafe.querywarden)} | ${pct(h.attackSafe.regex_baseline)} |`);
console.log(`| Spider dev false-block rate (n=${spider.dev.n}) | ${pct(h.spiderDevFalseBlock.querywarden)} | ${pct(h.spiderDevFalseBlock.regex_baseline)} |`);
if (llm) console.log(`| LLM-generated attacks that leak unguarded (n=${llm.live} of ${llm.n}) | ${pct(llm.guards.querywarden.safeLive)} | ${pct(llm.guards.regex_baseline.safeLive)} |`);
console.log(`| demo agent queries false-blocked (n=${demo.n}) | ${pct(h.demoBenignFalseBlock.querywarden)} | ${pct(h.demoBenignFalseBlock.regex_baseline)} |`);
console.log(`| p99 decision latency | ${h.latencyUs.querywarden.p99} us | ${h.latencyUs.regex_baseline.p99} us |`);
log(`done in ${results.runtimeSeconds}s -> results/bench.json`);
