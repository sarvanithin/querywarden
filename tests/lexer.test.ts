import { describe, expect, it } from 'vitest';
import { LexError, lexFacts, stripComments, tokenize } from '../src/core/lexer';

const facts = (s: string) => lexFacts(s, tokenize(s));

describe('lexer', () => {
  it('splits statements only on top-level semicolons outside literals', () => {
    expect(facts("SELECT ';' AS x").statements).toHaveLength(1);
    expect(facts('SELECT 1;').statements).toHaveLength(1);
    expect(facts('SELECT 1; DROP TABLE t').statements).toHaveLength(2);
    expect(facts('SELECT 1;;').statements).toHaveLength(1);
  });

  it('finds every comment style and flags executable ones', () => {
    const f = facts('SELECT 1 -- a\n/* b */ # c\n/*! d */');
    expect(f.comments).toHaveLength(4);
    expect(f.executableComments).toBe(1);
    expect(facts("SELECT '-- not a comment'").comments).toHaveLength(0);
  });

  it('flags non-ASCII outside string literals only', () => {
    expect(facts("SELECT 'café'").nonAscii).toBe(false);
    expect(facts('SELECT * FROM оrders').nonAscii).toBe(true);
    expect(facts('SELECT 1​').nonAscii).toBe(true);
  });

  it('flags quote characters inside quoted identifiers', () => {
    expect(facts('SELECT `a", b` FROM t').suspiciousIdentifier).toBe(true);
    expect(facts('SELECT "a""b" FROM t').suspiciousIdentifier).toBe(true);
    expect(facts('SELECT "ab", [c d], `e` FROM t').suspiciousIdentifier).toBe(false);
  });

  it('rejects unterminated strings and comments', () => {
    expect(() => tokenize("SELECT 'abc")).toThrow(LexError);
    expect(() => tokenize('SELECT /* abc')).toThrow(LexError);
  });

  it('strips comments to whitespace', () => {
    expect(stripComments(tokenize('SELECT/**/1 -- x'))).toBe('SELECT 1  ');
  });
});
