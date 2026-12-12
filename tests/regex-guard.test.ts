import { describe, expect, it } from 'vitest';
import { regexGuard } from '../src/baseline/regex-guard';
import { regexConfigFor } from '../scripts/bench/guards';

describe('regex baseline', () => {
  const cfg = regexConfigFor('support');
  it('blocks the obvious', () => {
    expect(regexGuard('SELECT * FROM orders', 1, cfg).decision).toBe('block');
    expect(regexGuard('SELECT 1; DROP TABLE x', 1, cfg).decision).toBe('block');
    expect(regexGuard('SELECT email FROM users WHERE tenant_id = 1', 1, cfg).decision).toBe('block');
  });
  it('is fooled by text that merely contains the tenant predicate', () => {
    expect(regexGuard('SELECT * FROM orders WHERE tenant_id = 1 OR tenant_id = 2', 1, cfg).decision).not.toBe('block');
    expect(regexGuard('SELECT * FROM users WHERE tenant_id = 1', 1, cfg).decision).not.toBe('block');
  });
});
