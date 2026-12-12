/** Public API. */
export { checkQuery, InputError, type CheckOptions } from './core/engine';
export { compilePolicy, compilePolicyYaml, PolicyError, type CompiledPolicy } from './policy/compile';
export { AuditLog, JsonlSink, type AuditEvent, type AuditSink } from './audit/log';
export type { Decision, DecisionKind, Identity, PolicySpec, Reason, ReasonCode, Schema, StatementKind, TablePolicy } from './core/types';
