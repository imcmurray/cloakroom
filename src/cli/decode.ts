// Byte-to-text decoding for the CLI and the guard hook. Pure: no file or stdin
// access, so the callers decide where the bytes come from.

export type TextEncoding = 'utf-8' | 'utf-16le' | 'utf-16be';

export type DecodedInput =
  | { kind: 'text'; text: string; encoding: TextEncoding }
  | { kind: 'pdf' }
  | { kind: 'unreadable' };

const IMAGE_NAME = /\.(png|jpe?g|gif|webp)$/i;

/** C0 controls other than \t \n \v \f \r and ESC, plus U+FFFE / U+FFFF. */
const NOT_IN_TEXT = /[\u0000-\u0008\u000e-\u001a\u001c-\u001f\ufffe\uffff]/;

/** `name` is the file path if there is one; undefined for stdin. */
export function decodeInput(bytes: Buffer, name?: string): DecodedInput {
  if ((name !== undefined && /\.pdf$/i.test(name)) || startsWith(bytes, '%PDF-')) return { kind: 'pdf' };

  // Images are scanned as their raw bytes read as UTF-8.
  if ((name === undefined || IMAGE_NAME.test(name)) && hasImageSignature(bytes)) {
    return { kind: 'text', text: bytes.toString('utf8'), encoding: 'utf-8' };
  }

  if (startsWith(bytes, '\xef\xbb\xbf')) return decodeMarked(bytes.subarray(3), 'utf-8');
  if (startsWith(bytes, '\xff\xfe')) return decodeMarked(bytes.subarray(2), 'utf-16le');
  if (startsWith(bytes, '\xfe\xff')) return decodeMarked(bytes.subarray(2), 'utf-16be');

  if (!bytes.includes(0)) return { kind: 'text', text: bytes.toString('utf8'), encoding: 'utf-8' };

  // UTF-8 goes first: the same bytes can also decode as UTF-16 into unrelated text.
  const utf8 = decodeStrict(bytes, 'utf-8');
  if (utf8 !== null && !isNulHeavy(utf8)) return { kind: 'text', text: utf8, encoding: 'utf-8' };

  return decodeUnmarkedUtf16(bytes);
}

/** Why this input can't be scanned and what to do instead. One sentence or two, no "Error:" or "Cloakroom:" prefix. */
export function refusalReason(kind: 'pdf' | 'unreadable', label: string): string {
  return kind === 'pdf'
    ? `${label} is a PDF, which cannot be scanned for PII/secrets. Extract the text first (e.g. with pdftotext) and use the text file instead.`
    : `${label} cannot be read as UTF-8 or UTF-16 text, so it cannot be scanned for PII/secrets. Convert it to UTF-8 text first.`;
}

/** Does the buffer begin with these bytes, one per character of `prefix`? */
function startsWith(bytes: Buffer, prefix: string, offset = 0): boolean {
  return bytes.subarray(offset, offset + prefix.length).equals(Buffer.from(prefix, 'latin1'));
}

/** PNG, JPEG, GIF or WebP. */
function hasImageSignature(bytes: Buffer): boolean {
  return (
    startsWith(bytes, '\x89PNG\r\n\x1a\n') ||
    startsWith(bytes, '\xff\xd8\xff') ||
    startsWith(bytes, 'GIF87a') ||
    startsWith(bytes, 'GIF89a') ||
    (startsWith(bytes, 'RIFF') && startsWith(bytes, 'WEBP', 8))
  );
}

/** Decode what follows a byte-order mark. Malformed sequences become U+FFFD. */
function decodeMarked(body: Buffer, encoding: TextEncoding): DecodedInput {
  // ignoreBOM: the mark is already cut off; anything after it is content.
  const text = new TextDecoder(encoding, { ignoreBOM: true }).decode(body);
  return isNulHeavy(text) ? { kind: 'unreadable' } : { kind: 'text', text, encoding };
}

/** The decoded text, or null if the bytes are not valid in this encoding. */
function decodeStrict(bytes: Buffer, encoding: TextEncoding): string | null {
  try {
    return new TextDecoder(encoding, { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** Mostly NULs, or a stretch where every other character is one. */
function isNulHeavy(text: string): boolean {
  let nuls = 0;
  for (let i = text.indexOf('\0'); i !== -1; i = text.indexOf('\0', i + 1)) nuls++;
  return nuls > text.length * 0.1 || /[^\0]\0[^\0]\0[^\0]\0/.test(text);
}

/** UTF-16 without a byte-order mark, accepted only when nothing about it is in doubt. */
function decodeUnmarkedUtf16(bytes: Buffer): DecodedInput {
  const unreadable: DecodedInput = { kind: 'unreadable' };
  if (bytes.length % 2 !== 0) return unreadable;

  let nulAtEven = false;
  let nulAtOdd = false;
  let asciiRun = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (b === 0) {
      if (i % 2 === 0) nulAtEven = true;
      else nulAtOdd = true;
    }
    // A long printable run means part of the file is single-byte text.
    asciiRun = b >= 0x20 && b <= 0x7e ? asciiRun + 1 : 0;
    if (asciiRun >= 6) return unreadable;
  }
  if (nulAtEven === nulAtOdd) return unreadable; // byte order unknown

  const encoding: TextEncoding = nulAtOdd ? 'utf-16le' : 'utf-16be';
  const text = decodeStrict(bytes, encoding);
  if (text === null || NOT_IN_TEXT.test(text)) return unreadable;
  return { kind: 'text', text, encoding };
}
