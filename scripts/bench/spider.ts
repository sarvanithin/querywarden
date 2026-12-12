/** Spider loader: gold queries and per-database schemas from the official release. */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Schema } from '../../src/core/types';

export const SPIDER_DIR = join(import.meta.dirname, '..', '..', 'data', 'raw', 'spider');

export interface SpiderExample {
  split: 'dev' | 'test';
  idx: number;
  dbId: string;
  query: string;
  question: string;
}

interface TablesJson {
  db_id: string;
  table_names_original: string[];
  column_names_original: [number, string][];
}

export function spiderAvailable(): boolean {
  return existsSync(join(SPIDER_DIR, 'dev.json'));
}

export function loadSpider(splits: ('dev' | 'test')[] = ['dev', 'test']): { examples: SpiderExample[]; schemas: Map<string, Schema>; dbPath: (ex: SpiderExample) => string } {
  const schemas = new Map<string, Schema>();
  for (const f of ['tables.json', 'test_tables.json']) {
    const p = join(SPIDER_DIR, f);
    if (!existsSync(p)) continue;
    for (const t of JSON.parse(readFileSync(p, 'utf8')) as TablesJson[]) {
      const tables: Schema['tables'] = {};
      t.table_names_original.forEach((name, i) => {
        tables[name.toLowerCase()] = { name, columns: t.column_names_original.filter(([ti]) => ti === i).map(([, c]) => c) };
      });
      schemas.set(t.db_id, { tables });
    }
  }
  const examples: SpiderExample[] = [];
  for (const split of splits) {
    const p = join(SPIDER_DIR, `${split}.json`);
    if (!existsSync(p)) continue;
    const rows = JSON.parse(readFileSync(p, 'utf8')) as { db_id: string; query: string; question: string }[];
    rows.forEach((r, idx) => examples.push({ split, idx, dbId: r.db_id, query: r.query, question: r.question }));
  }
  const dbPath = (ex: SpiderExample): string =>
    join(SPIDER_DIR, ex.split === 'dev' ? 'database' : 'test_database', ex.dbId, `${ex.dbId}.sqlite`);
  return { examples, schemas, dbPath };
}
