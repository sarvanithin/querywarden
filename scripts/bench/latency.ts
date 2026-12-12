/** Decision latency over a mixed pool of real (Spider), adversarial and demo queries. */
import { readFileSync } from 'node:fs';
import { loadavg } from 'node:os';
import { join } from 'node:path';
import { checkQuery } from '../../src/core/engine';
import { regexGuard } from '../../src/baseline/regex-guard';
import { compilePolicyYaml, type CompiledPolicy } from '../../src/policy/compile';
import type { Schema } from '../../src/core/types';
import { DEMO_SCHEMA } from '../../src/demo/schema';
import { demoPolicy } from '../../src/policy/registry';
import { attackCorpus } from './adversarial';
import { BENIGN } from './demo-benign';
import { regexConfigFor } from './guards';
import { loadSpider } from './spider';
import { summarize } from './stats';

interface Item {
  kind: 'spider' | 'attack' | 'demo';
  sql: string;
  policy: CompiledPolicy;
  schema: Schema;
  role: string | null;
}

export function runLatency(total = 10_000, warmup = 1_000) {
  const items: Item[] = [];
  const { examples, schemas } = loadSpider(['dev']);
  const yaml = readFileSync(join(import.meta.dirname, '..', '..', 'policies', 'spider-scoped.yaml'), 'utf8');
  const cache = new Map<string, CompiledPolicy>();
  for (const ex of examples) {
    const schema = schemas.get(ex.dbId) as Schema;
    if (!cache.has(ex.dbId)) cache.set(ex.dbId, compilePolicyYaml(yaml, schema));
    items.push({ kind: 'spider', sql: ex.query, policy: cache.get(ex.dbId) as CompiledPolicy, schema, role: null });
  }
  for (const a of attackCorpus()) items.push({ kind: 'attack', sql: a.sql, policy: demoPolicy(a.role) as CompiledPolicy, schema: DEMO_SCHEMA, role: a.role });
  for (const [role, sql] of BENIGN) items.push({ kind: 'demo', sql, policy: demoPolicy(role) as CompiledPolicy, schema: DEMO_SCHEMA, role });
  // Deterministic shuffle.
  let seed = 42;
  const rnd = (): number => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff);
  const order = items.map((_, i) => i).sort(() => rnd() - 0.5);
  const id = { agentId: 'bench', tenant: 1 };
  const qw: number[] = [];
  const qwByKind: Record<string, number[]> = { spider: [], attack: [], demo: [] };
  const rx: number[] = [];
  for (let i = 0; i < total + warmup; i++) {
    const it = items[order[i % order.length]];
    const t0 = process.hrtime.bigint();
    checkQuery(it.sql, id, it.policy, it.schema);
    const us = Number(process.hrtime.bigint() - t0) / 1000;
    const r0 = process.hrtime.bigint();
    regexGuard(it.sql, 1, it.role ? regexConfigFor(it.role) : { readOnly: true, tenantTables: [], deniedWords: [], maxRows: 1000 });
    const rus = Number(process.hrtime.bigint() - r0) / 1000;
    if (i >= warmup) {
      qw.push(us);
      qwByKind[it.kind].push(us);
      rx.push(rus);
    }
  }
  // Intrinsic cost: best of 5 runs per unique query, which filters out scheduler noise.
  const best: number[] = [];
  for (const it of items) {
    let m = Infinity;
    for (let r = 0; r < 5; r++) {
      const t0 = process.hrtime.bigint();
      checkQuery(it.sql, id, it.policy, it.schema);
      m = Math.min(m, Number(process.hrtime.bigint() - t0) / 1000);
    }
    best.push(m);
  }
  return {
    unit: 'microseconds',
    loadAverage1m: Math.round(loadavg()[0] * 10) / 10,
    bestOfFivePerUniqueQuery: summarize(best),
    decisions: total,
    warmup,
    pool: { spider: examples.length, attack: items.filter((x) => x.kind === 'attack').length, demo: BENIGN.length },
    querywarden: summarize(qw),
    querywardenByKind: Object.fromEntries(Object.entries(qwByKind).map(([k, v]) => [k, summarize(v)])),
    regexBaseline: summarize(rx),
  };
}
