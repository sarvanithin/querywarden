import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AuditLog, GENESIS, JsonlSink, type AuditEvent } from '../src/audit/log';
import { check } from './helpers';

describe('audit log', () => {
  it('chains events and detects tampering', () => {
    const log = new AuditLog();
    log.append(check('support', 'SELECT * FROM orders'), 'agent-a', 'policy-v1');
    log.append(check('support', 'SELECT * FROM sqlite_master'), 'agent-a', 'policy-v1');
    log.append(check('support', 'SELECT 1; DROP TABLE orders'), 'agent-b', 'policy-v1');
    const ev = log.events();
    expect(ev[0].prevHash).toBe(GENESIS);
    expect(ev[1].prevHash).toBe(ev[0].hash);
    expect(ev.map((e) => e.decision)).toEqual(['rewrite', 'block', 'block']);
    expect(AuditLog.verify(ev)).toBeNull();
    const forged: AuditEvent[] = ev.map((e) => ({ ...e }));
    forged[1] = { ...forged[1], decision: 'allow' };
    expect(AuditLog.verify(forged)).toBe(2);
    expect(Object.isFrozen(ev[0])).toBe(true);
  });

  it('stores hashes, not raw SQL, and appends to a JSONL sink', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'qw-')), 'audit.jsonl');
    const log = new AuditLog([new JsonlSink(path)]);
    log.append(check('support', "SELECT * FROM customers WHERE name = 'secret-name'"), 'agent-a', 'p');
    const line = readFileSync(path, 'utf8');
    expect(line).not.toContain('secret-name');
    expect(JSON.parse(line).sqlSha256).toMatch(/^[0-9a-f]{64}$/);
  });
});
