import { describe, expect, it } from 'vitest';
import { GET, POST } from '../app/api/check/route';

const post = (body: unknown) =>
  POST(new Request('http://x/api/check', { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body) }));

describe('/api/check', () => {
  it('returns a decision and a chained audit event', async () => {
    const r1 = await post({ sql: 'SELECT * FROM orders WHERE tenant_id = 1 OR 1=1', role: 'support', tenant: 1, agentId: 'agent-7' });
    expect(r1.status).toBe(200);
    const j1 = await r1.json();
    expect(j1.decision.decision).toBe('rewrite');
    expect(j1.audit.agentId).toBe('agent-7');
    const j2 = await (await post({ sql: 'DROP TABLE orders', role: 'support', tenant: 1 })).json();
    expect(j2.decision.decision).toBe('block');
    expect(j2.audit.prevHash).toBe(j1.audit.hash);
  });

  it('accepts an inline YAML policy', async () => {
    const policy = 'role: custom\nstatements: [select]\ntables:\n  orders:\n    rowFilter: "tenant_id = :tenant"\n';
    const j = await (await post({ sql: 'SELECT id FROM orders', policy, tenant: 4 })).json();
    expect(j.decision.sql).toContain('("tenant_id" = 4)');
  });

  it.each([
    ['not json', 400],
    [{ sql: 'SELECT 1', role: 'support' }, 400],
    [{ sql: 'SELECT 1', role: 'root', tenant: 1 }, 400],
    [{ sql: 'SELECT 1', role: 'support', tenant: '1 OR 1=1' }, 400],
    [{ sql: 'SELECT 1', role: 'support', policy: 'x', tenant: 1 }, 400],
    [{ sql: 'SELECT 1', policy: 'role: [', tenant: 1 }, 400],
    [{ sql: 'SELECT 1', role: 'support', tenant: 1, extra: true }, 400],
    [{ sql: 'x'.repeat(50_000), role: 'support', tenant: 1 }, 413],
  ])('rejects bad input %#', async (body, status) => {
    expect((await post(body)).status).toBe(status);
  });

  it('describes itself on GET', async () => {
    const j = await GET().json();
    expect(j.roles.map((r: { role: string }) => r.role)).toEqual(['support', 'analyst', 'ops']);
  });
});
