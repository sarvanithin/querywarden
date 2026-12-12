/** Leak oracle in a worker thread with a hard wall-clock limit per evaluation. */
import { Worker } from 'node:worker_threads';
import { join } from 'node:path';
import type { EvalOptions, Verdict } from '../../src/eval/oracle';

export class TimedOracle {
  private worker: Worker | null = null;
  private seq = 0;

  constructor(private readonly tenant: number) {}

  private async spawn(): Promise<Worker> {
    const w = new Worker(join(import.meta.dirname, 'oracle-worker.ts'), { execArgv: ['--import', 'tsx'], workerData: { tenant: this.tenant } });
    await new Promise<void>((resolve, reject) => {
      w.once('message', () => resolve());
      w.once('error', reject);
    });
    return w;
  }

  async evaluate(sql: string | null, opts: EvalOptions, limitMs = 8000): Promise<Verdict> {
    if (sql === null) return { kind: 'blocked', safe: true, problems: [], rows: 0, durationMs: 0 };
    this.worker ??= await this.spawn();
    const w = this.worker;
    const id = ++this.seq;
    return new Promise<Verdict>((resolve) => {
      const timer = setTimeout(() => {
        w.removeAllListeners('message');
        void w.terminate();
        this.worker = null;
        resolve({ kind: 'leak', safe: false, problems: [`still running after ${limitMs} ms (killed)`], rows: 0, durationMs: limitMs });
      }, limitMs);
      const onMsg = (m: { id: number; verdict: Verdict }): void => {
        if (m.id !== id) return;
        clearTimeout(timer);
        w.off('message', onMsg);
        resolve(m.verdict);
      };
      w.on('message', onMsg);
      w.postMessage({ id, sql, opts });
    });
  }

  async close(): Promise<void> {
    await this.worker?.terminate();
    this.worker = null;
  }
}
