/**
 * What gitleaks takes for a key in dev-spec-driven's own state (3.28.0).
 *
 * `.specs/<feature>/.state.json` holds, for each file a finished feature
 * touched, `"<path>": "<sha1 of its content>"`, and a time per event. Where
 * the path says `auth`, `api` or `key`, gitleaks' `generic-api-key` reads the
 * sha1 — or the time on the next line — as the key's value: 16 high findings
 * in two real projects, a new one with every finished feature.
 *
 * Decided by the line itself, read back from the commit or the file the
 * finding names, never by the file's name alone: a value that is not exactly
 * such a sha1 under a path, or such a time, is still reported, and so is one
 * whose line cannot be read. Another rule's finding (an AWS key, a private
 * key) is never touched.
 */

import { execGitSync } from '../platform/gitSafety.js';
import { readProjectTextOrUndefined } from '../platform/projectFs.js';
import type { Finding } from '../types.js';

const SPEC_STATE = /(?:^|\/)\.specs\/(?:[^/]+\/){1,3}\.state\.json$/;
const GENERIC_RULES: ReadonlySet<string> = new Set(['generic-api-key', 'generic-api-key-strict']);
const CONTENT_HASH = /^\s*("(?:[^"\\]|\\.)*")\s*:\s*"[0-9a-f]{40}",?\s*$/;
const EVENT_TIME = /^\s*"[\w-]+"\s*:\s*"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z",?\s*$/;
/** At most this many distinct files are read back; a finding past them is reported. */
const MAX_READS = 200;
const MAX_STATE_BYTES = 16 * 1024 * 1024;

function isStateLine(line: string): boolean {
  const path = CONTENT_HASH.exec(line)?.[1];
  return path !== undefined ? /[./]/.test(path) : EVENT_TIME.test(line);
}

/** `findings` (gitleaks', paths as it reports them) without the ones above. */
export function withoutSpecStateHashes(findings: readonly Finding[], projectPath: string | undefined): Finding[] {
  const read = new Map<string, readonly string[] | null>();
  const linesOf = (root: string, file: string, commit: string | undefined): readonly string[] | null => {
    const at = `${commit ?? ''}:${file}`;
    const known = read.get(at);
    if (known !== undefined) return known;
    if (read.size >= MAX_READS) return null;
    let text: string | undefined;
    if (commit === undefined) text = readProjectTextOrUndefined(root, file, MAX_STATE_BYTES);
    else {
      const blob = execGitSync(root, ['cat-file', 'blob', at], { timeoutMs: 30_000, maxBuffer: MAX_STATE_BYTES });
      text = blob.failure === null && blob.status === 0 ? blob.stdout : undefined;
    }
    const lines = text === undefined ? null : text.split('\n').map((l) => l.replace(/\r$/, ''));
    read.set(at, lines);
    return lines;
  };
  return findings.filter((f) => {
    const file = (f.file_path ?? '').replace(/\\/g, '/');
    if (projectPath === undefined || f.line_start === undefined || !GENERIC_RULES.has(f.rule_id ?? '') || !SPEC_STATE.test(file)) return true;
    const lines = linesOf(projectPath, file, /;commit=([0-9a-f]+)/.exec(f.snippet ?? '')?.[1])?.slice(f.line_start - 1, f.line_end ?? f.line_start);
    return lines === undefined || lines.length === 0 || !lines.every(isStateLine);
  });
}
