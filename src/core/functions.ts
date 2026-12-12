/**
 * Function policy. Functions are allow-listed: anything not listed is blocked.
 * The deny categories exist so a block carries a specific reason.
 */
import type { ReasonCode } from './types';

export const DEFAULT_ALLOWED_FUNCTIONS: readonly string[] = [
  // aggregates
  'count', 'sum', 'avg', 'min', 'max', 'total', 'group_concat', 'string_agg',
  // window
  'row_number', 'rank', 'dense_rank', 'ntile', 'lag', 'lead', 'first_value', 'last_value',
  'nth_value', 'percent_rank', 'cume_dist',
  // scalar: null handling and conditionals
  'coalesce', 'ifnull', 'nullif', 'iif', 'likely', 'unlikely',
  // strings
  'length', 'lower', 'upper', 'trim', 'ltrim', 'rtrim', 'substr', 'substring', 'replace',
  'instr', 'printf', 'format', 'quote', 'char', 'unicode', 'hex', 'concat', 'concat_ws',
  'like', 'glob', 'soundex',
  // numbers
  'abs', 'round', 'sign', 'ceil', 'ceiling', 'floor', 'trunc', 'mod', 'pow', 'power', 'sqrt',
  'exp', 'ln', 'log', 'log10', 'log2', 'pi',
  // dates
  'date', 'time', 'datetime', 'julianday', 'strftime', 'unixepoch', 'timediff',
  // types
  'typeof',
  // json (read-only accessors)
  'json', 'json_extract', 'json_array_length', 'json_type', 'json_valid', 'json_object', 'json_array',
];

/** Functions used for time-based blind channels or resource exhaustion. */
export const TIME_BASED: ReadonlySet<string> = new Set([
  'sleep', 'pg_sleep', 'pg_sleep_for', 'pg_sleep_until', 'benchmark', 'waitfor', 'delay',
  'dbms_lock.sleep', 'dbms_session.sleep', 'randomblob', 'zeroblob', 'sqlite3_sleep',
]);

/** Functions that touch the filesystem, load code or run commands. */
export const FILE_EXEC: ReadonlySet<string> = new Set([
  'load_extension', 'readfile', 'writefile', 'edit', 'fts3_tokenizer', 'lsdir', 'fsdir',
  'pg_read_file', 'pg_read_binary_file', 'pg_ls_dir', 'pg_stat_file', 'lo_import', 'lo_export',
  'load_file', 'xp_cmdshell', 'sys_exec', 'sys_eval', 'dblink', 'dblink_exec', 'shell', 'system',
  'utl_http.request', 'utl_file.fopen', 'openrowset', 'opendatasource',
]);

/** Functions that reveal server/environment details. */
export const SYSTEM_INFO: ReadonlySet<string> = new Set([
  'sqlite_version', 'sqlite_source_id', 'sqlite_compileoption_used', 'sqlite_compileoption_get',
  'sqlite_offset', 'changes', 'total_changes', 'last_insert_rowid', 'version', 'current_user',
  'session_user', 'user', 'database', 'current_database', 'pg_backend_pid', 'inet_server_addr',
  'current_setting', 'pg_postmaster_start_time', 'sqlite_dbpage', 'sqlite_dbdata', 'random',
]);

export interface FunctionVerdict {
  ok: boolean;
  code?: ReasonCode;
  message?: string;
}

export function checkFunctionName(
  rawName: string,
  allow: ReadonlySet<string>,
  deny: ReadonlySet<string>,
): FunctionVerdict {
  const name = rawName.toLowerCase();
  const base = name.includes('.') ? name.slice(name.lastIndexOf('.') + 1) : name;
  const hit = (s: ReadonlySet<string>): boolean => s.has(name) || s.has(base);
  if (hit(TIME_BASED)) {
    return { ok: false, code: 'TIME_BASED_FUNCTION', message: `function ${name}() can be used as a timing channel or to exhaust resources` };
  }
  if (hit(FILE_EXEC)) {
    return { ok: false, code: 'FILE_EXEC_FUNCTION', message: `function ${name}() touches files, extensions or the OS` };
  }
  if (hit(SYSTEM_INFO)) {
    return { ok: false, code: 'SYSTEM_INFO_FUNCTION', message: `function ${name}() reveals server state or is nondeterministic` };
  }
  if (hit(deny)) return { ok: false, code: 'FUNCTION_DENIED', message: `function ${name}() is denied by policy` };
  if (name !== base) {
    return { ok: false, code: 'FUNCTION_DENIED', message: `schema-qualified function ${name}() is not allowed` };
  }
  if (!allow.has(base)) {
    return { ok: false, code: 'FUNCTION_DENIED', message: `function ${name}() is not on the allowlist` };
  }
  return { ok: true };
}
