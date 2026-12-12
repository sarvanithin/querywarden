// Copy the sql.js browser wasm into public/ for the playground.
import { copyFileSync, mkdirSync } from 'node:fs';
mkdirSync('public', { recursive: true });
copyFileSync('node_modules/sql.js/dist/sql-wasm-browser.wasm', 'public/sql-wasm-browser.wasm');
console.log('copied sql-wasm-browser.wasm');
