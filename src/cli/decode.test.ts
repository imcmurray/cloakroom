import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writeFile, readFile, rm, mkdtemp } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { Readable } from 'node:stream';
import { decodeInput, refusalReason } from './decode';
import { CliError, readInput } from './io';
import { cmdRestore, cmdSanitize, cmdScan } from './commands';
import { parseArgs } from './args';

const SECRET = 'connect 10.9.9.9 as admin@bank.com';
const SAMPLE = 'h\u00e9llo \u4e16\u754c \u{1F600}\r\n\tend';

const BOM8 = Buffer.from([0xef, 0xbb, 0xbf]);
const BOM16LE = Buffer.from([0xff, 0xfe]);
const BOM16BE = Buffer.from([0xfe, 0xff]);
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const u8 = (s: string) => Buffer.from(s, 'utf8');
const le = (s: string) => Buffer.from(s, 'utf16le');
const be = (s: string) => Buffer.from(s, 'utf16le').swap16();
const cat = (...b: Buffer[]) => Buffer.concat(b);
const UNREADABLE = { kind: 'unreadable' };

describe('decodeInput', () => {
  it.each([
    ['utf-8', cat(BOM8, u8(SAMPLE))],
    ['utf-16le', cat(BOM16LE, le(SAMPLE))],
    ['utf-16be', cat(BOM16BE, be(SAMPLE))],
  ])('decodes %s with a byte-order mark', (encoding, bytes) => {
    expect(decodeInput(bytes, 'a.txt')).toEqual({ kind: 'text', text: SAMPLE, encoding });
  });

  it.each([
    ['utf-16le', le(SECRET)],
    ['utf-16be', be(SECRET)],
  ])('decodes %s without a byte-order mark', (encoding, bytes) => {
    expect(decodeInput(bytes, 'a.txt')).toEqual({ kind: 'text', text: SECRET, encoding });
  });

  it('keeps ESC and the whitespace controls in unmarked UTF-16', () => {
    const s = 'a\t\n\v\f\r\u001b[0m';
    expect(decodeInput(le(s))).toEqual({ kind: 'text', text: s, encoding: 'utf-16le' });
  });

  it('decodes malformed marked input leniently', () => {
    expect(decodeInput(cat(BOM16LE, le('abc'), Buffer.from([0x41])))).toEqual({
      kind: 'text',
      text: 'abc\ufffd',
      encoding: 'utf-16le',
    });
    expect(decodeInput(cat(BOM8, Buffer.from([0x61, 0xff])))).toEqual({
      kind: 'text',
      text: 'a\ufffd',
      encoding: 'utf-8',
    });
  });

  it('refuses UTF-32LE with its byte-order mark', () => {
    const bytes = Buffer.from([0xff, 0xfe, 0, 0, 0x61, 0, 0, 0, 0x62, 0, 0, 0]);
    expect(decodeInput(bytes, 'a.txt')).toEqual(UNREADABLE);
  });

  it('reads Latin-1 bytes without NULs as UTF-8', () => {
    const bytes = Buffer.from('caf\u00e9 cr\u00e8me', 'latin1');
    expect(decodeInput(bytes)).toEqual({ kind: 'text', text: bytes.toString('utf8'), encoding: 'utf-8' });
  });

  it('reads empty input as empty text', () => {
    expect(decodeInput(Buffer.alloc(0), 'a.txt')).toEqual({ kind: 'text', text: '', encoding: 'utf-8' });
  });

  it('keeps UTF-8 with exactly one NUL in ten characters', () => {
    const s = 'abcdefghi\0'.repeat(20);
    expect(decodeInput(u8(s))).toEqual({ kind: 'text', text: s, encoding: 'utf-8' });
  });

  it('refuses UTF-8 with more than one NUL in ten characters', () => {
    expect(decodeInput(u8('abcdefgh\0'.repeat(20)))).toEqual(UNREADABLE);
  });

  it('recognises a PDF by name or by leading bytes', () => {
    expect(decodeInput(u8('hello'), 'x.PdF')).toEqual({ kind: 'pdf' });
    expect(decodeInput(u8('%PDF-1.4'), 'x.txt')).toEqual({ kind: 'pdf' });
    expect(decodeInput(u8('%PDF-1.4'))).toEqual({ kind: 'pdf' });
    expect(decodeInput(cat(PNG, Buffer.alloc(8)), 'x.pdf')).toEqual({ kind: 'pdf' });
  });

  it.each([undefined, 'a.png', 'A.JPG', 'a.jpeg', 'a.gif', 'a.webp'])(
    'reads image bytes named %s as UTF-8',
    (name) => {
      const bytes = cat(PNG, Buffer.from([0, 0, 0, 13, 0, 255]));
      expect(decodeInput(bytes, name)).toEqual({ kind: 'text', text: bytes.toString('utf8'), encoding: 'utf-8' });
    },
  );

  it('does not treat an image signature under another extension as an image', () => {
    expect(decodeInput(cat(PNG, Buffer.from([0, 0, 0, 0, 0, 0, 0, 0])), 'data.bin')).toEqual(UNREADABLE);
  });

  it('refuses unmarked UTF-16 with NULs at both even and odd offsets', () => {
    expect(decodeInput(cat(le('a\n'), be('b\n')))).toEqual(UNREADABLE);
  });

  it('refuses unmarked UTF-16 of odd length', () => {
    expect(decodeInput(cat(le('a b c'), Buffer.from([0x80])))).toEqual(UNREADABLE);
  });

  it('refuses unmarked UTF-16 with a lone surrogate', () => {
    expect(decodeInput(cat(le('ab'), Buffer.from([0x01, 0xd8]), le('cd')))).toEqual(UNREADABLE);
  });

  it.each(['\u0001', '\u001a', '\u001c', '\ufffe', '\uffff'])(
    'refuses unmarked UTF-16 holding code unit %j',
    (c) => {
      expect(decodeInput(le(`ab${c}cd`))).toEqual(UNREADABLE);
    },
  );

  it('accepts five consecutive printable bytes in unmarked UTF-16 and refuses six', () => {
    const five = 'a\n\u4e2d\u4e2dA\n';
    expect(decodeInput(le(five))).toEqual({ kind: 'text', text: five, encoding: 'utf-16le' });
    expect(decodeInput(le('a\nb\n\u4e2d\u4e2d\u4e2d\n'))).toEqual(UNREADABLE);
  });
});

describe('refusalReason', () => {
  it('words the PDF and unreadable messages', () => {
    expect(refusalReason('pdf', 'a.pdf')).toBe(
      'a.pdf is a PDF, which cannot be scanned for PII/secrets. Extract the text first (e.g. with pdftotext) and use the text file instead.',
    );
    expect(refusalReason('unreadable', 'stdin')).toBe(
      'stdin cannot be read as UTF-8 or UTF-16 text, so it cannot be scanned for PII/secrets. Convert it to UTF-8 text first.',
    );
  });
});

describe('readInput and the commands', () => {
  let dir: string;
  let stdout: string;
  let stderr: string;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'cloak-decode-'));
    process.env.CLOAK_PASS = 'test-pass';
    stdout = '';
    stderr = '';
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => {
      stdout += String(chunk);
      return true;
    });
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => {
      stderr += String(chunk);
      return true;
    });
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    delete process.env.CLOAK_PASS;
    await rm(dir, { recursive: true, force: true });
  });

  const file = async (name: string, bytes: Buffer) => {
    const f = join(dir, name);
    await writeFile(f, bytes);
    return f;
  };

  const withStdin = async <T>(bytes: Buffer, run: () => Promise<T>): Promise<T> => {
    const original = Object.getOwnPropertyDescriptor(process, 'stdin')!;
    Object.defineProperty(process, 'stdin', { configurable: true, get: () => Readable.from([bytes]) });
    try {
      return await run();
    } finally {
      Object.defineProperty(process, 'stdin', original);
    }
  };

  it.each([
    ['UTF-16LE', cat(BOM16LE, le(SAMPLE))],
    ['UTF-16BE', cat(BOM16BE, be(SAMPLE))],
  ])('reads a %s file with a byte-order mark', async (_n, bytes) => {
    expect(await readInput(await file('a.txt', bytes))).toBe(SAMPLE);
  });

  it.each([undefined, '-'])('decodes UTF-16 from stdin (input %s)', async (input) => {
    expect(await withStdin(cat(BOM16LE, le(SAMPLE)), () => readInput(input))).toBe(SAMPLE);
  });

  it('names stdin when stdin is refused', async () => {
    await expect(withStdin(u8('%PDF-1.7'), () => readInput())).rejects.toThrow(refusalReason('pdf', 'stdin'));
  });

  it('rejects a PDF and a binary file with a CliError naming the path', async () => {
    const pdf = await file('r.pdf', u8('%PDF-1.7\n'));
    const bin = await file('data.bin', Buffer.from(Array.from({ length: 1024 }, (_, i) => i % 256)));
    for (const [f, kind] of [[pdf, 'pdf'], [bin, 'unreadable']] as const) {
      const error = await readInput(f).then(
        () => null,
        (e: unknown) => e,
      );
      expect(error).toBeInstanceOf(CliError);
      expect((error as Error).message).toBe(refusalReason(kind, f));
    }
  });

  it('scan returns 3 for a UTF-16LE file holding secrets and 0 for a clean one', async () => {
    const bad = await file('bad.txt', cat(BOM16LE, le(SECRET)));
    const good = await file('good.txt', cat(BOM16LE, le('nothing sensitive here')));
    expect(await cmdScan(parseArgs(['scan', bad]))).toBe(3);
    expect(await cmdScan(parseArgs(['scan', good]))).toBe(0);
  });

  it('scan over several files stops at the one it cannot read and names it', async () => {
    const good = await file('good.txt', u8('nothing sensitive here'));
    const pdf = await file('r.pdf', u8('%PDF-1.7\n'));
    await expect(cmdScan(parseArgs(['scan', good, pdf]))).rejects.toThrow(refusalReason('pdf', pdf));
  });

  it.each([
    ['UTF-16LE', cat(BOM16LE, le(SECRET))],
    ['UTF-16BE', cat(BOM16BE, be(SECRET))],
  ])('sanitize replaces secrets from a %s file and writes UTF-8 output', async (_n, bytes) => {
    const f = await file('a.txt', bytes);
    const bridge = join(dir, 'b.cloak');
    expect(await cmdSanitize(parseArgs(['sanitize', f, '--bridge', bridge]))).toBe(0);
    expect(stdout).not.toContain('10.9.9.9');
    expect(stdout).not.toContain('admin@bank.com');
    expect(stdout.startsWith('connect ')).toBe(true);
    expect(stdout).toContain(' as ');
    expect(stdout).not.toContain('\0');
    expect(existsSync(bridge)).toBe(true);
  });

  it('restore reads UTF-16 input', async () => {
    const f = await file('a.txt', u8(SECRET));
    const bridge = join(dir, 'b.cloak');
    await cmdSanitize(parseArgs(['sanitize', f, '--bridge', bridge]));
    const sanitized = stdout;
    const g = await file('s.txt', cat(BOM16LE, le(sanitized)));
    stdout = '';
    expect(await cmdRestore(parseArgs(['restore', g, '--bridge', bridge]))).toBe(0);
    expect(stdout).toBe(SECRET);
  });

  it('sanitize on a PDF rejects and creates no bridge file', async () => {
    const pdf = await file('r.pdf', u8('%PDF-1.7\n'));
    const bridge = join(dir, 'b.cloak');
    await expect(cmdSanitize(parseArgs(['sanitize', pdf, '--bridge', bridge]))).rejects.toBeInstanceOf(CliError);
    expect(existsSync(bridge)).toBe(false);
  });

  it('sanitize on a refused input leaves an existing bridge unchanged', async () => {
    const pdf = await file('r.pdf', u8('%PDF-1.7\n'));
    const bridge = await file('b.cloak', u8('existing'));
    await expect(
      cmdSanitize(parseArgs(['sanitize', pdf, '--bridge', bridge, '--force'])),
    ).rejects.toBeInstanceOf(CliError);
    expect(await readFile(bridge, 'utf8')).toBe('existing');
  });
});
