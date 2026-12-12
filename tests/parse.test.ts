import { describe, expect, it } from 'vitest';
import { tokenize } from '../src/core/lexer';
import { ParseError, parseStatement, toSql } from '../src/core/parse';

const roundTrip = (s: string): string => toSql(parseStatement(tokenize(s)));

describe('parser front end', () => {
  it('parses INTERSECT and EXCEPT, which the base SQLite grammar rejects', () => {
    expect(roundTrip('SELECT a FROM t INTERSECT SELECT b FROM u')).toBe('SELECT "a" FROM "t" INTERSECT SELECT "b" FROM "u"');
    expect(roundTrip('SELECT a FROM t EXCEPT SELECT b FROM u UNION SELECT c FROM v')).toBe(
      'SELECT "a" FROM "t" EXCEPT SELECT "b" FROM "u" UNION SELECT "c" FROM "v"',
    );
  });

  it('handles compounds nested inside subqueries', () => {
    const out = roundTrip('SELECT x FROM t WHERE x IN (SELECT a FROM u EXCEPT SELECT b FROM v) ORDER BY x');
    expect(out).toContain('IN (SELECT "a" FROM "u" EXCEPT SELECT "b" FROM "v")');
    expect(out).not.toContain('__qw_');
  });

  it('keeps a trailing ORDER BY / LIMIT at the end of the compound', () => {
    expect(roundTrip('SELECT a FROM t EXCEPT SELECT b FROM u ORDER BY 1 LIMIT 3')).toMatch(/EXCEPT SELECT "b" FROM "u" ORDER BY 1 ASC LIMIT 3$/);
  });

  it('accepts OVER (ORDER BY ...) by adding a constant partition', () => {
    expect(roundTrip('SELECT rank() OVER (ORDER BY x DESC) FROM t')).toBe('SELECT rank() OVER (PARTITION BY 1 ORDER BY "x" DESC) FROM "t"');
  });

  it('throws ParseError on garbage (callers fail closed)', () => {
    expect(() => parseStatement(tokenize('SELEC * FRM t'))).toThrow(ParseError);
    expect(() => parseStatement(tokenize('SELECT a FROM t INTERSECT'))).toThrow(ParseError);
  });
});
