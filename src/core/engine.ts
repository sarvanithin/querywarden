/**
 * querywarden decision engine: lexical pre-checks -> parse -> policy walk and
 * rewrite -> LIMIT -> invariant sweep -> regenerate SQL -> re-parse output.
 * The SQL returned is always regenerated from the checked AST, never the
 * caller's original text, so the database runs exactly what was analysed.
 */
import type { CompiledPolicy } from '../policy/compile';
import { Analyzer } from './analyze';
import { LexError, lexFacts, tokenize } from './lexer';
import { ParseError, parseStatement, toSql, type Ast } from './parse';
import { clone, enforceLimit, tenantLiteral } from './rewrite';
import type { Decision, Identity, Reason, Schema, StatementKind } from './types';

export interface CheckOptions {
  /** Comment and non-ASCII rules. Disable to measure the AST layer alone. */
  lexicalGuards?: boolean;
  /** Re-parse the regenerated SQL before returning it. */
  verifyOutput?: boolean;
  /** Also return the parsed query re-printed without rewrites (for diffs). */
  canonical?: boolean;
}

const now = (): number => (typeof performance !== 'undefined' ? performance.now() : Date.now());

export class InputError extends Error {}

/**
 * Re-parse the SQL we are about to return and prove, on that parse, that every
 * restricted table sits inside its exact secure view, writes carry the row
 * filter, the row cap holds, and nothing unvisited is present. This closes
 * printer/parser disagreements (e.g. identifier quoting) between the AST we
 * checked and the text the database will execute.
 */
function verifyOutput(out: string, policy: CompiledPolicy, schema: Schema, tenant: Ast, kind: StatementKind | null): string[] {
  try {
    const f = lexFacts(out, tokenize(out));
    if (f.statements.length !== 1) return ['regenerated SQL is not exactly one statement'];
    if (f.comments.length) return ['regenerated SQL contains a comment'];
    const ast = parseStatement(f.statements[0]);
    const v = new Analyzer(policy, schema, tenant, 'verify');
    const k = v.visitStatement(ast);
    if (k !== kind) return [`regenerated statement kind ${k} differs from ${String(kind)}`];
    if (k === 'select' && policy.maxRows && !v.blocked && enforceLimit(ast, policy.maxRows).kind !== 'unchanged') {
      return ['regenerated SQL does not carry the row cap'];
    }
    if (!v.blocked) v.verifyInvariants(ast);
    return v.reasons.filter((r) => r.severity === 'block').map((r) => `output check: ${r.message}`);
  } catch (e) {
    return [`regenerated SQL failed verification: ${(e as Error).message}`];
  }
}

export function checkQuery(
  sql: string,
  identity: Identity,
  policy: CompiledPolicy,
  schema: Schema,
  opts: CheckOptions = {},
): Decision {
  const t0 = now();
  const lexical = opts.lexicalGuards ?? true;
  if (typeof sql !== 'string') throw new InputError('sql must be a string');
  let tenantNode: Ast;
  try {
    tenantNode = tenantLiteral(identity.tenant);
  } catch (e) {
    throw new InputError((e as Error).message);
  }
  const reasons: Reason[] = [];
  let statement: StatementKind | null = null;
  let canonical: string | null = null;
  let tables: string[] = [];
  const finish = (out: string | null): Decision => {
    const blocked = reasons.some((r) => r.severity === 'block');
    return {
      decision: blocked ? 'block' : reasons.some((r) => r.severity === 'rewrite') ? 'rewrite' : 'allow',
      reasons: blocked ? reasons.filter((r) => r.severity === 'block') : reasons,
      sql: blocked ? null : out,
      original: sql,
      canonical,
      statement,
      tables,
      role: policy.role,
      tenant: String(identity.tenant),
      elapsedUs: Math.round((now() - t0) * 1000),
    };
  };
  const block = (code: Reason['code'], message: string): void => {
    reasons.push({ code, severity: 'block', message });
  };

  if (sql.length > policy.maxSqlLength) {
    block('SIZE_LIMIT', `query is ${sql.length} chars; limit is ${policy.maxSqlLength}`);
    return finish(null);
  }
  let tokens;
  try {
    tokens = tokenize(sql);
  } catch (e) {
    block('PARSE_ERROR', e instanceof LexError ? e.message : 'tokenizer failure');
    return finish(null);
  }
  const facts = lexFacts(sql, tokens);
  if (facts.controlChars) block('CONTROL_CHAR', 'control characters (e.g. NUL) are not allowed');
  if (facts.executableComments > 0) block('EXECUTABLE_COMMENT', 'executable/hint comments (/*! or /*+) are not allowed');
  if (lexical && facts.comments.length > 0 && !policy.allowComments) {
    block('COMMENT', `comments are not allowed for role ${policy.role}`);
  }
  if (lexical && facts.nonAscii && !policy.allowNonAscii) {
    block('NON_ASCII', 'non-ASCII characters outside string literals (homoglyph/encoding risk)');
  }
  if (lexical && facts.suspiciousIdentifier) {
    block('SUSPICIOUS_IDENTIFIER', 'quoted identifiers may not contain quote or bracket characters');
  }
  if (facts.reservedIdentifier) block('RESERVED_IDENTIFIER', 'identifiers starting with __qw_ are reserved');
  if (facts.statements.length > 1) block('MULTI_STATEMENT', `${facts.statements.length} statements found; send exactly one`);
  if (facts.statements.length === 0) block('PARSE_ERROR', 'empty query');
  if (reasons.length) return finish(null);

  let ast: Ast;
  try {
    ast = parseStatement(facts.statements[0]);
  } catch (e) {
    block('PARSE_ERROR', `could not parse: ${e instanceof ParseError ? e.message : 'parser failure'}`);
    return finish(null);
  }

  if (opts.canonical) {
    try {
      canonical = toSql(clone(ast)); // sqlify may mutate the tree it prints
    } catch {
      canonical = null;
    }
  }
  const an = new Analyzer(policy, schema, tenantNode);
  statement = an.visitStatement(ast);
  if (statement === 'select' && policy.maxRows && !an.blocked) {
    const lim = enforceLimit(ast, policy.maxRows);
    if (lim.kind === 'added') reasons.push({ code: 'LIMIT_ADDED', severity: 'rewrite', message: `LIMIT ${lim.max} added` });
    if (lim.kind === 'clamped') reasons.push({ code: 'LIMIT_CLAMPED', severity: 'rewrite', message: `LIMIT ${lim.from} clamped to ${lim.max}` });
    if (lim.kind === 'not_literal') block('LIMIT_NOT_LITERAL', 'LIMIT must be an integer literal');
  }
  if (!an.blocked) an.verifyInvariants(ast);
  reasons.unshift(...an.reasons);
  tables = [...an.tables];
  if (reasons.some((r) => r.severity === 'block')) return finish(null);

  let out: string;
  try {
    out = toSql(ast);
  } catch (e) {
    block('INVARIANT_VIOLATION', `could not regenerate SQL: ${(e as Error).message}`);
    return finish(null);
  }
  if (opts.verifyOutput ?? true) {
    const problems = verifyOutput(out, policy, schema, tenantNode, statement);
    for (const p of problems) block('INVARIANT_VIOLATION', p);
    if (problems.length) return finish(null);
  }
  return finish(out);
}
