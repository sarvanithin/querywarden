/**
 * Parsing front end. Wraps node-sql-parser's SQLite grammar and adds support for
 * INTERSECT / EXCEPT compounds (which that grammar rejects) by splitting them on
 * the token stream and chaining the parsed members the same way the library
 * chains UNION members (`set_op` + `_next`). Any failure throws ParseError: the
 * engine treats that as a block (fail closed).
 */
import * as nsp from 'node-sql-parser/build/sqlite';
import { type Token } from './lexer';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Ast = Record<string, any>;

export class ParseError extends Error {}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const mod = nsp as any;
const ParserCtor = mod.Parser ?? mod.default?.Parser;
const parser = new ParserCtor();
const OPT = { database: 'sqlite' };

const HARD_SET_OPS = new Set(['intersect', 'except']);
const SET_OPS = new Set(['union', 'intersect', 'except']);
const SELECT_START = new Set(['select', 'with', 'values']);

const lower = (t: Token): string => t.text.toLowerCase();
const isWord = (t: Token, words: Set<string>): boolean => t.type === 'word' && words.has(lower(t));
const textOf = (tokens: Token[]): string => tokens.map((t) => (t.type === 'comment' ? ' ' : t.text)).join('');

function astifyOne(text: string): Ast {
  let r: Ast | Ast[];
  try {
    r = parser.astify(text, OPT);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    throw new ParseError(msg.length > 200 ? `${msg.slice(0, 200)}...` : msg);
  }
  if (Array.isArray(r)) {
    if (r.length !== 1) throw new ParseError(`expected one statement, parser produced ${r.length}`);
    r = r[0];
  }
  if (!r || typeof r !== 'object') throw new ParseError('empty statement');
  return r as Ast;
}

function matchParen(tokens: Token[], i: number): number {
  let d = 0;
  for (let j = i; j < tokens.length; j++) {
    if (tokens[j].type === 'lparen') d++;
    else if (tokens[j].type === 'rparen') {
      d--;
      if (d === 0) return j;
    }
  }
  throw new ParseError('unbalanced parentheses');
}

const hasHardSetOp = (tokens: Token[]): boolean => tokens.some((t) => isWord(t, HARD_SET_OPS));

/** Replace parenthesised sub-selects that contain INTERSECT/EXCEPT with placeholders. */
function replaceGroups(tokens: Token[], ph: Map<string, Ast>): Token[] {
  const out: Token[] = [];
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i];
    if (t.type !== 'lparen') {
      out.push(t);
      i++;
      continue;
    }
    const j = matchParen(tokens, i);
    const inner = tokens.slice(i + 1, j);
    if (!hasHardSetOp(inner)) {
      out.push(...tokens.slice(i, j + 1));
    } else {
      const first = inner.find((x) => x.type !== 'ws' && x.type !== 'comment');
      if (first && isWord(first, SELECT_START)) {
        const id = `__qw_c${ph.size}`;
        ph.set(id, parseCompound(inner, ph));
        out.push(t, { type: 'word', text: `SELECT 1 FROM ${id}`, start: t.start, depth: t.depth + 1 }, tokens[j]);
      } else {
        out.push(t, ...replaceGroups(inner, ph), tokens[j]);
      }
    }
    i = j + 1;
  }
  return out;
}

function substitute(node: unknown, ph: Map<string, Ast>): void {
  if (ph.size === 0 || node === null || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const x of node) substitute(x, ph);
    return;
  }
  const n = node as Ast;
  if (n.type === 'select' && Array.isArray(n.from) && n.from.length === 1) {
    const name = n.from[0]?.table;
    if (typeof name === 'string' && ph.has(name)) {
      const repl = ph.get(name) as Ast;
      for (const k of Object.keys(n)) delete n[k];
      Object.assign(n, repl);
      return;
    }
  }
  for (const k of Object.keys(n)) substitute(n[k], ph);
}

function parseCompound(tokens: Token[], ph: Map<string, Ast>): Ast {
  if (!hasHardSetOp(tokens)) {
    const ast = astifyOne(textOf(tokens));
    substitute(ast, ph);
    return ast;
  }
  const flat = replaceGroups(tokens, ph);
  // Split members at top-level set operators.
  const members: Token[][] = [];
  const ops: string[] = [];
  let cur: Token[] = [];
  let depth = 0;
  for (let i = 0; i < flat.length; i++) {
    const t = flat[i];
    if (t.type === 'lparen') depth++;
    if (t.type === 'rparen') depth--;
    if (depth === 0 && isWord(t, SET_OPS)) {
      let op = lower(t);
      // UNION ALL: look ahead past whitespace.
      let k = i + 1;
      while (k < flat.length && (flat[k].type === 'ws' || flat[k].type === 'comment')) k++;
      if (op === 'union' && k < flat.length && flat[k].type === 'word' && lower(flat[k]) === 'all') {
        op = 'union all';
        i = k;
      }
      members.push(cur);
      ops.push(op);
      cur = [];
      continue;
    }
    cur.push(t);
  }
  members.push(cur);
  if (members.some((m) => m.every((t) => t.type === 'ws' || t.type === 'comment'))) {
    throw new ParseError('empty compound member');
  }
  const asts = members.map((m) => {
    const a = astifyOne(textOf(m));
    substitute(a, ph);
    if (a.type !== 'select') throw new ParseError('compound member is not a SELECT');
    return a;
  });
  // A member parsed alone may already carry its own UNION chain; append to its tail.
  const tail = (a: Ast): Ast => {
    let x = a;
    while (x._next) x = x._next;
    return x;
  };
  for (let i = 0; i < ops.length; i++) {
    const t = tail(asts[i]);
    t._next = asts[i + 1];
    t.set_op = ops[i];
  }
  return asts[0];
}

/**
 * The grammar requires PARTITION BY inside OVER (...). `OVER (ORDER BY x)` is
 * equivalent to `OVER (PARTITION BY 1 ORDER BY x)` (one constant partition),
 * so insert that before parsing.
 */
function normalizeWindows(tokens: Token[]): Token[] {
  const sig = (i: number): number => {
    let j = i;
    while (j < tokens.length && (tokens[j].type === 'ws' || tokens[j].type === 'comment')) j++;
    return j;
  };
  const out: Token[] = [];
  for (let i = 0; i < tokens.length; i++) {
    out.push(tokens[i]);
    if (tokens[i].type !== 'word' || lower(tokens[i]) !== 'over') continue;
    const p = sig(i + 1);
    if (tokens[p]?.type !== 'lparen') continue;
    const q = sig(p + 1);
    if (tokens[q]?.type === 'word' && lower(tokens[q]) === 'order') {
      out.push(...tokens.slice(i + 1, p + 1), { type: 'word', text: 'PARTITION BY 1 ', start: tokens[p].start, depth: tokens[p].depth + 1 });
      i = p;
    }
  }
  return out;
}

/** Parse one statement's tokens into an AST (comments are ignored). */
export function parseStatement(tokens: Token[]): Ast {
  const ph = new Map<string, Ast>();
  return parseCompound(normalizeWindows(tokens), ph);
}

/** Regenerate SQLite SQL from an AST. */
export function toSql(ast: Ast): string {
  try {
    return parser.sqlify(ast, OPT) as string;
  } catch (e) {
    throw new ParseError(`could not regenerate SQL: ${e instanceof Error ? e.message : String(e)}`);
  }
}

/** Parse a standalone expression (used for policy row filters and masks). */
export function parseExpression(expr: string): Ast {
  const ast = astifyOne(`SELECT ${expr} AS __qw_expr`);
  const col = ast.columns?.[0]?.expr;
  if (!col || ast.columns.length !== 1 || ast.from) throw new ParseError(`not a single expression: ${expr}`);
  return col as Ast;
}
