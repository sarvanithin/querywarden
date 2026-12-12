/**
 * A small SQLite-flavoured tokenizer. It is not the security boundary (the AST
 * is); it exists to (a) find comments, stacked statements and non-ASCII outside
 * literals before parsing, (b) hand the parser comment-free text, and (c) split
 * INTERSECT/EXCEPT compounds that the upstream SQLite grammar cannot parse.
 */

export type TokenType =
  | 'ws'
  | 'comment'
  | 'string'
  | 'qident'
  | 'blob'
  | 'number'
  | 'word'
  | 'param'
  | 'punct'
  | 'lparen'
  | 'rparen'
  | 'semicolon';

export interface Token {
  type: TokenType;
  text: string;
  start: number;
  /** Parenthesis depth at the token (lparen/rparen carry the outer depth). */
  depth: number;
  /** Comment flavour, for policy messages. */
  executable?: boolean;
}

export class LexError extends Error {}

const WORD_START = /[A-Za-z_\u0080-￿]/;
const WORD_CHAR = /[A-Za-z0-9_$\u0080-￿]/;

function readQuoted(sql: string, i: number, close: string): number {
  // Returns index just past the closing quote; doubled quotes are escapes.
  let j = i + 1;
  while (j < sql.length) {
    if (sql[j] === close) {
      if (close !== ']' && sql[j + 1] === close) {
        j += 2;
        continue;
      }
      return j + 1;
    }
    j++;
  }
  throw new LexError(`unterminated ${close === "'" ? 'string literal' : 'quoted identifier'}`);
}

export function tokenize(sql: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  let depth = 0;
  const push = (type: TokenType, end: number, extra: Partial<Token> = {}): void => {
    out.push({ type, text: sql.slice(i, end), start: i, depth, ...extra });
    i = end;
  };
  while (i < sql.length) {
    const c = sql[i];
    const n = sql[i + 1];
    if (/\s/.test(c)) {
      let j = i + 1;
      while (j < sql.length && /\s/.test(sql[j])) j++;
      push('ws', j);
    } else if (c === '-' && n === '-') {
      const j = sql.indexOf('\n', i);
      push('comment', j === -1 ? sql.length : j);
    } else if (c === '#') {
      const j = sql.indexOf('\n', i);
      push('comment', j === -1 ? sql.length : j);
    } else if (c === '/' && n === '*') {
      const j = sql.indexOf('*/', i + 2);
      if (j === -1) throw new LexError('unterminated block comment');
      push('comment', j + 2, { executable: sql[i + 2] === '!' || sql[i + 2] === '+' });
    } else if (c === "'") {
      push('string', readQuoted(sql, i, "'"));
    } else if ((c === 'x' || c === 'X') && n === "'") {
      const j = readQuoted(sql, i + 1, "'");
      push('blob', j);
    } else if (c === '"') {
      push('qident', readQuoted(sql, i, '"'));
    } else if (c === '`') {
      push('qident', readQuoted(sql, i, '`'));
    } else if (c === '[') {
      push('qident', readQuoted(sql, i, ']'));
    } else if (/[0-9]/.test(c) || (c === '.' && n !== undefined && /[0-9]/.test(n))) {
      let j = i + 1;
      while (j < sql.length && /[0-9A-Za-z_.]/.test(sql[j])) {
        if ((sql[j] === 'e' || sql[j] === 'E') && (sql[j + 1] === '+' || sql[j + 1] === '-')) j++;
        j++;
      }
      push('number', j);
    } else if (WORD_START.test(c)) {
      let j = i + 1;
      while (j < sql.length && WORD_CHAR.test(sql[j])) j++;
      push('word', j);
    } else if (c === '?' || c === ':' || c === '@' || c === '$') {
      let j = i + 1;
      while (j < sql.length && WORD_CHAR.test(sql[j])) j++;
      push('param', j);
    } else if (c === '(') {
      push('lparen', i + 1);
      depth++;
    } else if (c === ')') {
      depth = Math.max(0, depth - 1);
      push('rparen', i + 1);
    } else if (c === ';') {
      push('semicolon', i + 1);
    } else {
      push('punct', i + 1);
    }
  }
  return out;
}

export interface LexFacts {
  comments: Token[];
  executableComments: number;
  /** Non-empty statements separated by top-level semicolons. */
  statements: Token[][];
  nonAscii: boolean;
  controlChars: boolean;
  reservedIdentifier: boolean;
  /** Quoted identifiers whose body contains quote/bracket characters. */
  suspiciousIdentifier: boolean;
}

export function lexFacts(sql: string, tokens: Token[]): LexFacts {
  const comments = tokens.filter((t) => t.type === 'comment');
  const statements: Token[][] = [];
  let cur: Token[] = [];
  for (const t of tokens) {
    if (t.type === 'semicolon') {
      if (cur.some((x) => x.type !== 'ws' && x.type !== 'comment')) statements.push(cur);
      cur = [];
    } else cur.push(t);
  }
  if (cur.some((x) => x.type !== 'ws' && x.type !== 'comment')) statements.push(cur);
  let nonAscii = false;
  for (const t of tokens) {
    if (t.type === 'string' || t.type === 'comment') continue;
    // eslint-disable-next-line no-control-regex
    if (/[^\x00-\x7f]/.test(t.text)) nonAscii = true;
  }
  // eslint-disable-next-line no-control-regex
  const controlChars = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(sql);
  const reservedIdentifier = tokens.some(
    (t) => (t.type === 'word' || t.type === 'qident') && /__qw_/i.test(t.text),
  );
  const suspiciousIdentifier = tokens.some((t) => t.type === 'qident' && /["`[\]]/.test(t.text.slice(1, -1)));
  return {
    suspiciousIdentifier,
    comments,
    executableComments: comments.filter((c) => c.executable).length,
    statements,
    nonAscii,
    controlChars,
    reservedIdentifier,
  };
}

/** Rebuild SQL text from tokens with comments replaced by a single space. */
export function stripComments(tokens: Token[]): string {
  return tokens.map((t) => (t.type === 'comment' ? ' ' : t.text)).join('');
}
