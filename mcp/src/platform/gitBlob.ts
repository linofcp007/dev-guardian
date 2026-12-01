/**
 * git's blob id, computed in Node, and what a runner reads as UTF-8 — one definition for every reader of the working
 * tree's bytes that asks whether they are what git stores (3.20.0): the diff's own passes
 * (`testintegrity/gitChanges.ts`: `storedAs`, a `working-tree-encoding` file read as its bytes) and the secrets pass's
 * listing of the files git stores re-encoded (`runners/git.ts#encodedUnlikeHead`). Pure: bytes in, an answer out, no
 * git call — `git hash-object --no-filters` hashes the bytes as they are, so it cannot see through what a checkout
 * writes into them.
 */

import { createHash } from 'node:crypto';

/**
 * The id git gives `bytes` as a blob (`blob <length> NUL` and the bytes, hashed): SHA-1, or SHA-256 beside a 64-digit
 * id. Not exported while no other module needs it (`scripts/unusedExports.mjs`): export it here, never copy it.
 */
function blobIdOf(bytes: Buffer, like: string): string {
  return createHash(like.length === 64 ? 'sha256' : 'sha1')
    .update(`blob ${String(bytes.length)}\0`)
    .update(bytes)
    .digest('hex');
}

/**
 * Whether `bytes` are the blob `id`, as they are or with a checkout's CRLF line ends back to LF (Git for Windows'
 * default `core.autocrlf=true`, an `eol=crlf`): the bytes a checkout of that blob writes are then no change.
 */
export function isBlobUpToCrlf(bytes: Buffer, id: string): boolean {
  if (blobIdOf(bytes, id) === id) return true;
  return blobIdOf(Buffer.from(bytes.toString('latin1').replace(/\r\n/g, '\n'), 'latin1'), id) === id;
}

/** UTF-8 with no tolerance: a byte it has no character for throws. */
const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true });

/**
 * Whether `bytes` are well-formed UTF-8 with no NUL — what every runner that reads UTF-8 runs as it is. A file really
 * in UTF-16 holds NULs (or starts with a mark, no UTF-8 lead byte); a Latin-1 or Shift_JIS one's non-ASCII bytes are no
 * well-formed UTF-8.
 */
export function readsAsUtf8(bytes: Uint8Array): boolean {
  if (bytes.includes(0)) return false;
  try {
    STRICT_UTF8.decode(bytes);
    return true;
  } catch {
    return false;
  }
}
