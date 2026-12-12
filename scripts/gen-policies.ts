/** Bundle policies/*.yaml (demo roles) into src/generated/policies.json for the app. */
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { compilePolicyYaml } from '../src/policy/compile';
import { DEMO_SCHEMA } from '../src/demo/schema';

const dir = join(import.meta.dirname, '..', 'policies');
const DEMO_ROLES = ['support', 'analyst', 'ops'];
const out = DEMO_ROLES.map((role) => {
  const yaml = readFileSync(join(dir, `${role}.yaml`), 'utf8');
  const p = compilePolicyYaml(yaml, DEMO_SCHEMA); // validates
  if (p.role !== role) throw new Error(`${role}.yaml declares role ${p.role}`);
  return { role, description: p.spec.description ?? '', yaml };
});
const extra = readdirSync(dir).filter((f) => f.endsWith('.yaml') && !DEMO_ROLES.includes(f.replace('.yaml', '')));
mkdirSync(join(import.meta.dirname, '..', 'src', 'generated'), { recursive: true });
writeFileSync(join(import.meta.dirname, '..', 'src', 'generated', 'policies.json'), JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${out.length} demo policies (${extra.length} benchmark-only policies left on disk)`);
