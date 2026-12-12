/** Round-trip helpers used by the output verifier: AST -> SQL -> AST. */
import { tokenize } from './lexer';
import { parseStatement, toSql, type Ast } from './parse';

export function canonJson(x: unknown): string {
  return JSON.stringify(x, (k, v) => (k === 'tableList' || k === 'columnList' ? undefined : v));
}

export function roundTripSelect(select: Ast): Ast {
  return parseStatement(tokenize(toSql(select)));
}

export function roundTripWhere(expr: Ast): Ast {
  const stmt: Ast = {
    with: null, type: 'select', options: null, distinct: null,
    columns: [{ expr: { type: 'number', value: 1 }, as: null }],
    from: null, where: expr, groupby: null, having: null, orderby: null, limit: null, for_update: null,
  };
  return roundTripSelect(stmt).where as Ast;
}
