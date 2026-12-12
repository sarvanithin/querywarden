/**
 * POST /api/check  { sql, role | policy, tenant, agentId? }  ->  { decision, audit }
 * GET  /api/check  -> usage and the available demo roles.
 * Stateless apart from a per-instance, hash-chained audit log (in memory).
 */
import { z } from 'zod';
import { AuditLog } from '../../../src/audit/log';
import { checkQuery, InputError } from '../../../src/core/engine';
import { DEMO_SCHEMA } from '../../../src/demo/schema';
import { compilePolicyYaml, PolicyError, type CompiledPolicy } from '../../../src/policy/compile';
import { DEMO_POLICIES, demoPolicy } from '../../../src/policy/registry';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const MAX_BODY = 40_000;
const roles = DEMO_POLICIES.map((p) => p.role) as [string, ...string[]];

const Body = z
  .object({
    sql: z.string().min(1).max(20_000),
    role: z.enum(roles).optional(),
    policy: z.string().min(1).max(16_000).optional(),
    tenant: z.union([z.number().int().min(0).max(1_000_000), z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/)]),
    agentId: z.string().regex(/^[\w.:@-]{1,64}$/).optional(),
  })
  .strict()
  .refine((b) => Boolean(b.role) !== Boolean(b.policy), { message: 'send exactly one of role or policy' });

const audit = new AuditLog();

const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

export async function POST(req: Request): Promise<Response> {
  const text = await req.text();
  if (text.length > MAX_BODY) return json(413, { error: `body larger than ${MAX_BODY} bytes` });
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return json(400, { error: 'body must be JSON' });
  }
  const parsed = Body.safeParse(raw);
  if (!parsed.success) {
    const i = parsed.error.issues[0];
    return json(400, { error: `${i.path.join('.') || 'body'}: ${i.message}` });
  }
  const b = parsed.data;
  let policy: CompiledPolicy;
  let policyText: string;
  try {
    if (b.policy) {
      policy = compilePolicyYaml(b.policy, DEMO_SCHEMA);
      policyText = b.policy;
    } else {
      policy = demoPolicy(b.role as string) as CompiledPolicy;
      policyText = DEMO_POLICIES.find((p) => p.role === b.role)?.yaml ?? '';
    }
  } catch (e) {
    if (e instanceof PolicyError) return json(400, { error: e.message });
    throw e;
  }
  const agentId = b.agentId ?? 'anonymous';
  try {
    const decision = checkQuery(b.sql, { agentId, tenant: b.tenant }, policy, DEMO_SCHEMA, { canonical: true });
    const event = audit.append(decision, agentId, policyText);
    return json(200, { decision, audit: event });
  } catch (e) {
    if (e instanceof InputError) return json(400, { error: e.message });
    throw e;
  }
}

export function GET(): Response {
  return json(200, {
    usage: 'POST JSON { sql, role, tenant, agentId? } or { sql, policy: "<yaml>", tenant }',
    roles: DEMO_POLICIES.map((p) => ({ role: p.role, description: p.description })),
    schema: Object.fromEntries(Object.entries(DEMO_SCHEMA.tables).map(([k, v]) => [k, v.columns])),
  });
}
