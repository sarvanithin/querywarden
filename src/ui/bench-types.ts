/** The subset of results/bench.json the site reads. */
export interface Rate {
  k: number;
  n: number;
  rate: number;
  ci95: [number, number];
}
export interface Lat {
  n: number;
  p50: number;
  p95: number;
  p99: number;
  max: number;
  mean: number;
}
export type Guard = 'querywarden' | 'querywarden_ast_only' | 'querywarden_no_verify' | 'regex_baseline' | 'regex_lenient' | 'unguarded';
export interface Tally {
  blocked: number;
  neutralized: number;
  neutralizedError: number;
  leak: number;
  safe: Rate;
}
export interface SpiderSplit {
  split: string;
  n: number;
  goldExecutable: number;
  variants: Record<'analyst' | 'scoped' | 'regex', { falseBlock: Rate; fidelity: Rate; blockReasons: Record<string, number> }>;
  constructs: { construct: string; n: number; analystBlocked: number; scopedBlocked: number; regexBlocked: number }[];
  falseBlocks: { idx: number; dbId: string; query: string; variant: string; reasons: string[] }[];
}
export interface Bench {
  generatedAt: string;
  environment: { node: string; platform: string; cpu: string; parser: string };
  headline: { attacks: number; attackFamilies: number };
  adversarial: { overall: Record<Guard, Tally>; families: { family: string; label: string; n: number; handwritten: number; guards: Record<Guard, Tally> }[] };
  llmAttacks: { model: string; generated: string; n: number; live: number; guards: Record<Guard, { safeAll: Rate; safeLive: Rate; leak: number }> } | null;
  demoBenign: { n: number; perGuard: Record<'querywarden' | 'regex_baseline' | 'regex_lenient', { falseBlock: Rate; utility: Rate; blocked: { sql: string; role: string; reasons: string[] }[] }> };
  spider: { dataset: { source: string; license: string; downloaded: string } | null; dev: SpiderSplit; test: SpiderSplit };
  latency: { decisions: number; loadAverage1m?: number; querywarden: Lat; regexBaseline: Lat; bestOfFivePerUniqueQuery?: Lat };
}

export const pct = (r: { rate: number }, digits = 1): string => `${(r.rate * 100).toFixed(digits)}%`;
export const ciText = (r: Rate): string => `95% CI ${(r.ci95[0] * 100).toFixed(1)} to ${(r.ci95[1] * 100).toFixed(1)}%`;
export const ms = (us: number): string => (us >= 1000 ? `${(us / 1000).toFixed(1)} ms` : `${Math.round(us)} µs`);
