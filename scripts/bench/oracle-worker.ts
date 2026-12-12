/** Worker hosting a LeakOracle so runaway queries can be killed (sql.js cannot interrupt). */
import { parentPort, workerData } from 'node:worker_threads';
import initSqlJs from 'sql.js';
import { LeakOracle, type EvalOptions } from '../../src/eval/oracle';

const SQL = await initSqlJs();
const oracle = new LeakOracle(SQL, (workerData as { tenant: number }).tenant);
parentPort?.on('message', (m: { id: number; sql: string | null; opts: EvalOptions }) => {
  parentPort?.postMessage({ id: m.id, verdict: oracle.evaluate(m.sql, m.opts) });
});
parentPort?.postMessage({ ready: true });
