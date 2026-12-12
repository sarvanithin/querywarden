/** Small statistics helpers for the benchmark. */

export interface Rate {
  k: number;
  n: number;
  rate: number;
  /** Wilson 95% interval. */
  ci95: [number, number];
}

export function wilson(k: number, n: number): Rate {
  if (n === 0) return { k, n, rate: 0, ci95: [0, 0] };
  const z = 1.96;
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  const r = (x: number): number => Math.round(x * 10000) / 10000;
  return { k, n, rate: r(p), ci95: [r(Math.max(0, c - h)), r(Math.min(1, c + h))] };
}

export function percentile(sorted: number[], p: number): number {
  if (!sorted.length) return 0;
  const i = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[i];
}

export function summarize(us: number[]): { n: number; p50: number; p95: number; p99: number; max: number; mean: number } {
  const s = [...us].sort((a, b) => a - b);
  const r = (x: number): number => Math.round(x * 10) / 10;
  return {
    n: s.length,
    p50: r(percentile(s, 50)),
    p95: r(percentile(s, 95)),
    p99: r(percentile(s, 99)),
    max: r(s[s.length - 1] ?? 0),
    mean: r(s.reduce((a, b) => a + b, 0) / (s.length || 1)),
  };
}
