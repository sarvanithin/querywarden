/**
 * Append-only, hash-chained audit log of decisions. Each event records who
 * asked, under which policy version, what was decided and why, plus hashes of
 * the submitted and executed SQL. Tampering with any stored event breaks the
 * chain, which `verify()` detects. Sinks: in-memory (default) and JSONL file.
 */
import { createHash, randomUUID } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import type { Decision } from '../core/types';

export interface AuditEvent {
  seq: number;
  id: string;
  ts: string;
  type: 'query.decided';
  agentId: string;
  role: string;
  tenant: string;
  policySha256: string;
  decision: Decision['decision'];
  reasonCodes: string[];
  tables: string[];
  sqlSha256: string;
  executedSha256: string | null;
  elapsedUs: number;
  prevHash: string;
  hash: string;
}

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex');
export const GENESIS = '0'.repeat(64);

function eventHash(e: Omit<AuditEvent, 'hash'>): string {
  const ordered = Object.keys(e)
    .sort()
    .map((k) => [k, (e as Record<string, unknown>)[k]]);
  return sha256(JSON.stringify(ordered));
}

export interface AuditSink {
  write(e: AuditEvent): void;
}

export class JsonlSink implements AuditSink {
  constructor(private readonly path: string) {}
  write(e: AuditEvent): void {
    appendFileSync(this.path, `${JSON.stringify(e)}\n`, { flag: 'a' });
  }
}

export class AuditLog {
  private readonly items: AuditEvent[] = [];

  constructor(private readonly sinks: AuditSink[] = []) {}

  append(decision: Decision, agentId: string, policyText: string): AuditEvent {
    const prevHash = this.items.length ? this.items[this.items.length - 1].hash : GENESIS;
    const body: Omit<AuditEvent, 'hash'> = {
      seq: this.items.length + 1,
      id: randomUUID(),
      ts: new Date().toISOString(),
      type: 'query.decided',
      agentId,
      role: decision.role,
      tenant: decision.tenant,
      policySha256: sha256(policyText),
      decision: decision.decision,
      reasonCodes: decision.reasons.map((r) => r.code),
      tables: decision.tables,
      sqlSha256: sha256(decision.original),
      executedSha256: decision.sql === null ? null : sha256(decision.sql),
      elapsedUs: decision.elapsedUs,
      prevHash,
    };
    const event: AuditEvent = Object.freeze({ ...body, hash: eventHash(body) });
    this.items.push(event);
    for (const s of this.sinks) s.write(event);
    return event;
  }

  events(): readonly AuditEvent[] {
    return this.items;
  }

  /** Recompute the chain; returns the seq of the first bad event or null if intact. */
  static verify(events: readonly AuditEvent[]): number | null {
    let prev = GENESIS;
    for (const e of events) {
      const { hash, ...body } = e;
      if (e.prevHash !== prev || eventHash(body) !== hash) return e.seq;
      prev = hash;
    }
    return null;
  }
}
