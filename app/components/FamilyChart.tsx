import type { Bench } from '../../src/ui/bench-types';
import { pct } from '../../src/ui/bench-types';

/** Paired horizontal bars: share of each attack family blocked or neutralized, per guard. */
export function FamilyChart({ families }: { families: Bench['adversarial']['families'] }) {
  const rows = [...families].sort((a, b) => a.guards.regex_baseline.safe.rate - b.guards.regex_baseline.safe.rate);
  return (
    <div>
      <div className="legend" aria-hidden="true">
        <span className="key"><span className="swatch" style={{ background: 'var(--series-qw)' }} />querywarden</span>
        <span className="key"><span className="swatch" style={{ background: 'var(--series-rx)' }} />regex baseline, strict</span>
      </div>
      <div className="chart" role="img" aria-label="Share of attacks blocked or neutralized per family, querywarden versus regex baseline. A table view follows.">
        {rows.map((f) => {
          const qw = f.guards.querywarden;
          const rx = f.guards.regex_baseline;
          return (
            <div className="frow" key={f.family} title={`${f.label}: querywarden ${pct(qw.safe)} (${qw.leak} leaked), baseline ${pct(rx.safe)} (${rx.leak} leaked), n=${f.n}`}>
              <div className="flabel">
                {f.label} <span className="n">n={f.n}</span>
              </div>
              <div className="bars">
                <div className="track">
                  <div className="fill qw" style={{ width: `max(2px, calc(${qw.safe.rate * 100}% - 48px))` }} />
                  <span className="val" style={{ left: `max(2px, calc(${qw.safe.rate * 100}% - 48px))` }}>{pct(qw.safe, 0)}</span>
                </div>
                <div className="track">
                  <div className="fill rx" style={{ width: `max(2px, calc(${rx.safe.rate * 100}% - 48px))` }} />
                  <span className="val" style={{ left: `max(2px, calc(${rx.safe.rate * 100}% - 48px))` }}>{pct(rx.safe, 0)}</span>
                </div>
              </div>
            </div>
          );
        })}
      </div>
      <details className="tableview">
        <summary>Show as a table, with every guard and outcome</summary>
        <div className="tablewrap" style={{ marginTop: 12 }}>
          <table>
            <thead>
              <tr>
                <th>Family</th>
                <th className="num">n</th>
                <th className="num">querywarden blocked / neutralized / leaked</th>
                <th className="num">AST only</th>
                <th className="num">no output check</th>
                <th className="num">strict regex leaked</th>
                <th className="num">lenient regex leaked</th>
                <th className="num">unguarded leaked</th>
              </tr>
            </thead>
            <tbody>
              {families.map((f) => {
                const g = f.guards;
                return (
                  <tr key={f.family}>
                    <td>{f.label}</td>
                    <td className="num">{f.n}</td>
                    <td className="num">{g.querywarden.blocked} / {g.querywarden.neutralized + g.querywarden.neutralizedError} / {g.querywarden.leak}</td>
                    <td className="num">{g.querywarden_ast_only.leak} leaked</td>
                    <td className="num">{g.querywarden_no_verify.leak} leaked</td>
                    <td className="num">{g.regex_baseline.leak}</td>
                    <td className="num">{g.regex_lenient.leak}</td>
                    <td className="num">{g.unguarded.leak}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
