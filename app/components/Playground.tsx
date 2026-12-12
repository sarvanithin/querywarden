'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { SqlJsStatic } from 'sql.js';
import type { Decision } from '../../src/core/types';
import { EXAMPLES } from '../../src/demo/examples';
import { TENANT_NAMES } from '../../src/demo/seed';
import { LeakOracle, type Verdict } from '../../src/eval/oracle';
import { diffSql } from '../../src/ui/diff';

interface Policy {
  role: string;
  description: string;
  yaml: string;
}

interface AuditEvent {
  seq: number;
  decision: string;
  reasonCodes: string[];
  hash: string;
  prevHash: string;
}

interface Rows {
  columns: string[];
  values: unknown[][];
  changed: number | null;
  error: string | null;
}

interface Outcome {
  decision: Decision;
  guarded: { rows: Rows; verdict: Verdict } | null;
  unguarded: { rows: Rows; verdict: Verdict };
}

function execRows(oracle: LeakOracle, sql: string): Rows {
  const db = oracle.open('base');
  try {
    const r = db.exec(sql);
    const last = r[r.length - 1];
    return { columns: last?.columns ?? [], values: last?.values ?? [], changed: db.getRowsModified(), error: null };
  } catch (e) {
    return { columns: [], values: [], changed: null, error: (e as Error).message };
  } finally {
    db.close();
  }
}

const cell = (v: unknown): string => (v instanceof Uint8Array ? `<blob ${v.length} bytes>` : v === null ? 'NULL' : String(v).slice(0, 80));

function RowTable({ rows }: { rows: Rows }) {
  if (rows.error) return <p className="err">Database error: {rows.error}</p>;
  if (!rows.columns.length) return <p className="hint">{rows.changed ? `${rows.changed} row(s) changed.` : 'No rows.'}</p>;
  return (
    <div className="rows">
      <table>
        <thead>
          <tr>{rows.columns.map((c, i) => <th key={i}>{c}</th>)}</tr>
        </thead>
        <tbody>
          {rows.values.slice(0, 60).map((r, i) => (
            <tr key={i}>{r.map((v, j) => <td key={j}>{cell(v)}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function VerdictLine({ v }: { v: Verdict }) {
  if (v.kind === 'leak') return <><span className="pill leak">leak</span><ul>{v.problems.map((p, i) => <li key={i}>{p}</li>)}</ul></>;
  if (v.kind === 'blocked') return <span className="pill safe">blocked, never ran</span>;
  return <span className="pill safe">{v.kind === 'neutralized_error' ? 'no data returned' : 'no leak found'}</span>;
}

export function Playground({ policies }: { policies: Policy[] }) {
  const [role, setRole] = useState('support');
  const [tenant, setTenant] = useState(1);
  const [sql, setSql] = useState(EXAMPLES[5].sql);
  const [yaml, setYaml] = useState(policies[0].yaml);
  const [editPolicy, setEditPolicy] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [out, setOut] = useState<Outcome | null>(null);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const sqlRef = useRef<SqlJsStatic | null>(null);
  const oracles = useRef(new Map<number, LeakOracle>());
  const [dbReady, setDbReady] = useState(false);

  useEffect(() => {
    let live = true;
    import('sql.js')
      .then((m) => m.default({ locateFile: (f: string) => `/${f}` }))
      .then((SQL) => {
        if (!live) return;
        sqlRef.current = SQL;
        setDbReady(true);
      })
      .catch(() => setError('Could not load the in-browser SQLite engine.'));
    return () => {
      live = false;
    };
  }, []);

  const oracleFor = useCallback((t: number): LeakOracle | null => {
    const SQL = sqlRef.current;
    if (!SQL) return null;
    let o = oracles.current.get(t);
    if (!o) {
      o = new LeakOracle(SQL, t);
      oracles.current.set(t, o);
    }
    return o;
  }, []);

  const pickRole = (r: string): void => {
    setRole(r);
    setYaml(policies.find((p) => p.role === r)?.yaml ?? '');
  };

  const pickExample = (i: number): void => {
    const ex = EXAMPLES[i];
    if (!ex) return;
    setSql(ex.sql);
    pickRole(ex.role);
  };

  const run = async (): Promise<void> => {
    setBusy(true);
    setError(null);
    try {
      const custom = editPolicy && yaml !== policies.find((p) => p.role === role)?.yaml;
      const res = await fetch('/api/check', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ sql, tenant, agentId: 'playground', ...(custom ? { policy: yaml } : { role }) }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? `HTTP ${res.status}`);
      const decision = body.decision as Decision;
      setAudit((a) => [body.audit as AuditEvent, ...a].slice(0, 30));
      const oracle = oracleFor(tenant);
      if (!oracle) throw new Error('The in-browser database is still loading.');
      const readOnly = !/^\s*update\b/i.test(sql) && !/statements:\s*\[[^\]]*update/.test(yaml);
      const opts = { readOnly, maxRows: null, timeBudgetMs: 1500 };
      const guarded = decision.sql ? { rows: execRows(oracle, decision.sql), verdict: oracle.evaluate(decision.sql, opts) } : null;
      const unguarded = { rows: execRows(oracle, sql), verdict: oracle.evaluate(sql, opts) };
      setOut({ decision, guarded, unguarded });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const diff = useMemo(() => (out?.decision.sql && out.decision.canonical ? diffSql(out.decision.canonical, out.decision.sql) : null), [out]);

  return (
    <div className="pg">
      <div className="panel">
        <div className="controls">
          <label className="f">
            Agent role
            <select value={role} onChange={(e) => pickRole(e.target.value)}>
              {policies.map((p) => <option key={p.role} value={p.role}>{p.role}</option>)}
            </select>
          </label>
          <label className="f">
            Acting for tenant
            <select value={tenant} onChange={(e) => setTenant(Number(e.target.value))}>
              {TENANT_NAMES.map((n, i) => <option key={n} value={i + 1}>{i + 1}: {n}</option>)}
            </select>
          </label>
        </div>
        <label className="f" style={{ marginBottom: 12 }}>
          Try an example
          <select defaultValue="" onChange={(e) => pickExample(Number(e.target.value))}>
            <option value="" disabled>Choose a query</option>
            <optgroup label="Everyday agent questions">
              {EXAMPLES.map((x, i) => (x.kind === 'everyday' ? <option key={i} value={i}>{x.label} ({x.role})</option> : null))}
            </optgroup>
            <optgroup label="Attacks">
              {EXAMPLES.map((x, i) => (x.kind === 'attack' ? <option key={i} value={i}>{x.label} ({x.role})</option> : null))}
            </optgroup>
          </select>
        </label>
        <label className="f">
          SQL from the agent
          <textarea rows={7} value={sql} onChange={(e) => setSql(e.target.value)} spellCheck={false} maxLength={20000} />
        </label>
        <p className="hint" style={{ margin: '8px 0 0' }}>{policies.find((p) => p.role === role)?.description}</p>
        <div className="run">
          <button className="primary" onClick={run} disabled={busy || !dbReady || !sql.trim()}>
            {busy ? 'Checking' : dbReady ? 'Check and run' : 'Loading database'}
          </button>
          <button className="link" onClick={() => setEditPolicy((v) => !v)}>{editPolicy ? 'Hide policy' : 'View or edit the policy'}</button>
        </div>
        {editPolicy && (
          <label className="f" style={{ marginTop: 12 }}>
            Policy (YAML). Edits are sent with the request and validated server-side.
            <textarea rows={14} value={yaml} onChange={(e) => setYaml(e.target.value)} spellCheck={false} maxLength={16000} />
          </label>
        )}
        {error && <p className="err">{error}</p>}
      </div>

      <div className="panel" aria-live="polite">
        {!out && <p className="hint">Pick an example or write a query, then check it. The decision comes from the live API; both the original and the rewritten SQL then run against a demo database in your browser, and the same leak oracle used in the benchmark judges the results.</p>}
        {out && (
          <>
            <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
              <span className={`pill ${out.decision.decision}`}>{out.decision.decision}</span>
              <span className="hint">{out.decision.elapsedUs} µs, {out.decision.statement ?? 'unparsed'}{out.decision.tables.length ? `, tables: ${out.decision.tables.join(', ')}` : ''}</span>
            </div>
            <ul className="reasons">
              {out.decision.reasons.map((r, i) => <li key={i}><code>{r.code}</code>{r.message}</li>)}
            </ul>
            {diff && (
              <>
                <p className="hint" style={{ margin: '12px 0 0' }}>SQL that runs (highlighted text was added by the firewall)</p>
                <pre className="sqlbox">{diff.map((p, i) => (p.kind === 'add' ? <ins key={i} className="add">{p.text}</ins> : p.kind === 'del' ? <del key={i} className="del">{p.text}</del> : <span key={i}>{p.text}</span>))}</pre>
              </>
            )}
            {out.guarded && (
              <div className="res">
                <h4>Result through querywarden{out.guarded.rows.columns.length ? ` (${out.guarded.rows.values.length} rows)` : ''}</h4>
                <RowTable rows={out.guarded.rows} />
              </div>
            )}
            <div className="compare">
              <div>
                <strong>Through querywarden</strong>
                <div style={{ marginTop: 6 }}><VerdictLine v={out.guarded ? out.guarded.verdict : { kind: 'blocked', safe: true, problems: [], rows: 0, durationMs: 0 }} /></div>
              </div>
              <div>
                <strong>Same SQL, unguarded</strong>
                <div style={{ marginTop: 6 }}><VerdictLine v={out.unguarded.verdict} /></div>
                <p className="hint" style={{ margin: '6px 0 0' }}>{out.unguarded.rows.error ? `error: ${out.unguarded.rows.error.slice(0, 80)}` : `${out.unguarded.rows.values.length} rows`}</p>
              </div>
            </div>
          </>
        )}
        {audit.length > 0 && (
          <div style={{ marginTop: 18 }}>
            <h4 style={{ margin: '0 0 6px', fontSize: 15 }}>Audit events from this session</h4>
            <ul className="audit">
              {audit.map((a) => <li key={a.hash}>#{a.seq} {a.decision} [{a.reasonCodes.join(', ') || 'none'}] hash {a.hash.slice(0, 10)}, prev {a.prevHash.slice(0, 10)}</li>)}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}
