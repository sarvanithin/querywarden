/** Demo role registry, built from policies/*.yaml by scripts/gen-policies.ts. */
import bundled from '../generated/policies.json';
import { DEMO_SCHEMA } from '../demo/schema';
import { compilePolicyYaml, type CompiledPolicy } from './compile';

export interface BundledPolicy {
  role: string;
  description: string;
  yaml: string;
}

export const DEMO_POLICIES: readonly BundledPolicy[] = bundled as BundledPolicy[];

const cache = new Map<string, CompiledPolicy>();

export function demoPolicy(role: string): CompiledPolicy | null {
  const hit = cache.get(role);
  if (hit) return hit;
  const src = DEMO_POLICIES.find((p) => p.role === role);
  if (!src) return null;
  const compiled = compilePolicyYaml(src.yaml, DEMO_SCHEMA);
  cache.set(role, compiled);
  return compiled;
}
