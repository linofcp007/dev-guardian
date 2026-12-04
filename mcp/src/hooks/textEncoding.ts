/**
 * A file's bytes as text, whatever Windows wrote them in (review of 3.0.0,
 * M3). PowerShell 5.1's `>` and `Out-File` write UTF-16LE by default;
 * `dev-guardian check --file` read every file as UTF-8, so each character of
 * such a file came with a NUL after it, no pattern matched, and a key in it
 * read "No secrets detected".
 *
 * UTF-16 is recognised by its byte-order mark, or — without one — when the
 * bytes are NUL-interleaved the way mostly-ASCII UTF-16 is (a NUL in nearly
 * every other byte, on one side only). Anything else is UTF-8, a UTF-8
 * byte-order mark dropped. Node built-ins only: the CLI loads it with its
 * bundle, `mcp/dist/engine.js`, at start.
 */

/** How much of the start of a file the NUL-interleaving guess reads. */
const SAMPLE = 4096;

/** UTF-16 in either byte order: big-endian is swapped to little-endian first. */
export function decodeUtf16(bytes: Uint8Array, order: 'le' | 'be'): string {
  const even = bytes.length - (bytes.length % 2);
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, even);
  const le = order === 'le' ? buf : Buffer.from(buf).swap16();
  return le.toString('utf16le');
}

/**
 * `le` / `be` when the start of `bytes` reads as mostly-ASCII UTF-16 with no
 * byte-order mark: at least 40% of the byte pairs have a NUL on one side, and
 * at most 5% on the other. `null` otherwise — binary data with NULs scattered
 * on both sides included.
 */
function utf16Order(bytes: Uint8Array): 'le' | 'be' | null {
  const pairs = Math.floor(Math.min(bytes.length, SAMPLE) / 2);
  if (pairs < 2) return null;
  let evenNul = 0;
  let oddNul = 0;
  for (let p = 0; p < pairs; p += 1) {
    if (bytes[2 * p] === 0) evenNul += 1;
    if (bytes[2 * p + 1] === 0) oddNul += 1;
  }
  if (oddNul >= 0.4 * pairs && evenNul <= 0.05 * pairs) return 'le';
  if (evenNul >= 0.4 * pairs && oddNul <= 0.05 * pairs) return 'be';
  return null;
}

/** `bytes` as text by their byte-order mark (UTF-16 LE/BE, UTF-8: the mark dropped), or null when they start with none. */
function byMark(bytes: Uint8Array): string | null {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return decodeUtf16(bytes.subarray(2), 'le');
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return decodeUtf16(bytes.subarray(2), 'be');
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return Buffer.from(bytes.subarray(3)).toString('utf8');
  return null;
}

/** `bytes` as text: UTF-16 LE/BE by byte-order mark or NUL-interleaving, else UTF-8 (its byte-order mark dropped). */
export function decodeText(bytes: Uint8Array): string {
  const marked = byMark(bytes);
  if (marked !== null) return marked;
  const order = utf16Order(bytes);
  return order === null ? Buffer.from(bytes).toString('utf8') : decodeUtf16(bytes, order);
}

/**
 * `bytes` as text by their byte-order mark alone, else UTF-8 — never the NUL-interleaving guess, for a file one tool
 * may have extended in another encoding: Windows PowerShell 5.1's `>>` appends UTF-16LE with no mark to a file in any
 * other encoding, and the guess read such a short file whole as UTF-16 (3.21.0, the private list).
 */
export function decodeMarked(bytes: Uint8Array): string {
  return byMark(bytes) ?? Buffer.from(bytes).toString('utf8');
}

const LF = 0x0a;

/**
 * What another tool appended to a file with a UTF-16 byte-order mark (3.22.0), read the way that tool wrote it — or
 * null. The tail is everything after the file's last line break in its own byte order; `line` is the file's line it
 * starts on. It reads as UTF-8 when it holds no NUL and ends with a LF byte (`echo x >> list` from Git Bash or
 * PowerShell 7), each line decoded strictly — one that is not UTF-8 reads as blank; as UTF-16 in the other byte
 * order when it holds a line break of that order (Windows PowerShell 5.1's `>>` onto a big-endian file, an odd last
 * byte dropped). Anything else is no tail: no mark, a file ending with its own line break, an editor-saved last line
 * with no final break. The caller reads terms from it beside the file's own reading ({@link decodeMarked}).
 */
export function appendedTail(bytes: Uint8Array): { text: string; line: number } | null {
  const le = bytes[0] === 0xff && bytes[1] === 0xfe;
  const be = bytes[0] === 0xfe && bytes[1] === 0xff;
  if (!le && !be) return null;
  let cut = 2;
  let line = 1;
  for (let i = 2; i + 1 < bytes.length; i += 2) {
    if (le ? bytes[i] === LF && bytes[i + 1] === 0 : bytes[i] === 0 && bytes[i + 1] === LF) {
      cut = i + 2;
      line += 1;
    }
  }
  const tail = bytes.subarray(cut);
  if (tail.length === 0) return null;
  if (!tail.includes(0) && tail[tail.length - 1] === LF) {
    const strict = new TextDecoder('utf-8', { fatal: true });
    const pieces: string[] = [];
    let from = 0;
    for (let i = 0; i < tail.length; i += 1) {
      if (tail[i] !== LF) continue;
      try {
        pieces.push(strict.decode(tail.subarray(from, i)));
      } catch {
        pieces.push('');
      }
      from = i + 1;
    }
    return { text: pieces.join('\n'), line };
  }
  for (let i = 0; i + 1 < tail.length; i += 2) {
    if (le ? tail[i] === 0 && tail[i + 1] === LF : tail[i] === LF && tail[i + 1] === 0) {
      return { text: decodeUtf16(tail, le ? 'be' : 'le'), line };
    }
  }
  return null;
}
