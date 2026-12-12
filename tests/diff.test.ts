import { describe, expect, it } from 'vitest';
import { diffSql } from '../src/ui/diff';

describe('diffSql', () => {
  it('marks only inserted tokens as additions', () => {
    const parts = diffSql('SELECT "id" FROM "orders"', 'SELECT "id" FROM (SELECT * FROM "orders" WHERE ("tenant_id" = 1)) AS "orders" LIMIT 50');
    const added = parts.filter((p) => p.kind === 'add').map((p) => p.text).join('');
    expect(parts.filter((p) => p.kind === 'del')).toHaveLength(0);
    expect(added).toContain('"tenant_id" = 1');
    expect(added).toContain('LIMIT 50');
    expect(parts.map((p) => p.text).join('')).toBe('SELECT "id" FROM (SELECT * FROM "orders" WHERE ("tenant_id" = 1)) AS "orders" LIMIT 50');
  });
});
