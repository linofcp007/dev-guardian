import { describe, expect, it } from 'vitest';
import { appendedTail, decodeText } from '../../../src/hooks/textEncoding.js';

const TEXT = 'password = "é-ünïcode ✓ 1234"\nline two\n';

function be(text: string): Buffer {
  return Buffer.from(text, 'utf16le').swap16();
}

describe('decodeText (review M3)', () => {
  it.each([
    ['UTF-8', Buffer.from(TEXT, 'utf8')],
    ['UTF-8 with a BOM', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(TEXT, 'utf8')])],
    ['UTF-16LE with a BOM', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(TEXT, 'utf16le')])],
    ['UTF-16BE with a BOM', Buffer.concat([Buffer.from([0xfe, 0xff]), be(TEXT)])],
    ['UTF-16LE, NUL-interleaved', Buffer.from(TEXT, 'utf16le')],
    ['UTF-16BE, NUL-interleaved', be(TEXT)],
  ])('%s', (_label, bytes) => expect(decodeText(bytes)).toBe(TEXT));

  it('an odd trailing byte of UTF-16 is dropped, not a crash', () => {
    const bytes = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('ab', 'utf16le'), Buffer.from([0x41])]);
    expect(decodeText(bytes)).toBe('ab');
  });

  it('binary data with NULs on both sides stays UTF-8', () => {
    const bytes = Buffer.from([0, 0, 1, 0, 0, 2, 0, 0, 3, 4, 0, 0]);
    expect(decodeText(bytes)).toBe(bytes.toString('utf8'));
  });

  it('an empty file is empty', () => expect(decodeText(Buffer.alloc(0))).toBe(''));
});

// 3.22.0 (PUB-L1): what another tool appended to a file in UTF-16, read the way that tool wrote it.
describe('appendedTail', () => {
  const LE = (s: string): Buffer => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, 'utf16le')]);
  const BE = (s: string): Buffer => Buffer.concat([Buffer.from([0xfe, 0xff]), be(s)]);
  const u8 = (s: string): Buffer => Buffer.from(s, 'utf8');

  it('a UTF-8 append: its text, from the line after the last line break in the file’s own order', () => {
    expect(appendedTail(Buffer.concat([LE('a1\r\nb2\r\n'), u8('NewClientCo\nOther\n')]))).toEqual({ text: 'NewClientCo\nOther', line: 3 });
    expect(appendedTail(Buffer.concat([BE('a1\r\n'), u8('NewClientCo\r\n')]))).toEqual({ text: 'NewClientCo\r', line: 2 });
  });

  it('the other order (Windows PowerShell 5.1’s >> onto a big-endian file), an odd last byte dropped', () => {
    expect(appendedTail(Buffer.concat([BE('a1\r\n'), Buffer.from('NewClientCo\r\n', 'utf16le')]))).toEqual({ text: 'NewClientCo\r\n', line: 2 });
    expect(appendedTail(Buffer.concat([LE('a1\r\n'), be('Xy\r\n'), Buffer.from([0x41])]))).toEqual({ text: 'Xy\r\n', line: 2 });
    // Ending with a LF byte and holding NULs: the other order, never the UTF-8 reading.
    expect(appendedTail(Buffer.concat([LE('a1\r\n'), be('Xy\r\n')]))).toEqual({ text: 'Xy\r\n', line: 2 });
  });

  it('X3 a piece that is not UTF-8 reads as blank (strict decoding), the others as written', () => {
    const cp1252 = Buffer.from([0x43, 0x6f, 0x6e, 0x63, 0x65, 0x69, 0xe7, 0xe3, 0x6f, 0x0d, 0x0a]);
    expect(appendedTail(Buffer.concat([LE('a1\r\n'), cp1252, u8('Fine\n')]))).toEqual({ text: '\nFine', line: 2 });
  });

  it('null: no mark, a UTF-8 mark, a file ending with its own line break, an editor-shaped file with no final break', () => {
    expect(appendedTail(u8('acme-intranet\nNewClientCo\n'))).toBeNull();
    expect(appendedTail(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), u8('acme\n')]))).toBeNull();
    expect(appendedTail(LE('acme-intranet\r\nClientCorp\r\n'))).toBeNull();
    expect(appendedTail(BE('acme-intranet\r\nClientCorp\r\n'))).toBeNull();
    // L14 / L16: NULs in the tail, and no line break of the other order.
    expect(appendedTail(LE('acme-intranet\r\nClientCorp'))).toBeNull();
    expect(appendedTail(BE('acme-intranet\r\nClientCorp'))).toBeNull();
    // X2: a CJK last line whose bytes read as ASCII, not ending with a LF byte.
    expect(appendedTail(LE('acme-intranet\r\n伊整瑳整'))).toBeNull();
    // A Gurmukhi character inside it (high byte 0x0A), a CJK one last: no UTF-8 tail either.
    expect(appendedTail(LE('acme-intranet\r\n整整ਸ整'))).toBeNull();
  });
});
