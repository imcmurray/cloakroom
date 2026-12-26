// Random, format-preserving fake generators.
//
// KEY INSIGHT: we draw fakes from ranges that are RESERVED for documentation /
// testing, so the output is realistic enough for an LLM to reason about, yet
// provably not a real-world value:
//   - IPv4:  RFC 5737  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
//   - Email: RFC 2606  (example.com / .test)
//   - Phone: 555-0100..555-0199 (reserved for fiction)
//   - SSN:   area 900-999 (never issued by the SSA)
//   - Card:  Luhn-valid test BIN 4000 (Visa test space)
//
// Randomness: decoys are drawn from crypto.getRandomValues, independently of the
// original value, so a decoy carries no information about what it replaces.
// Consistency (the same value → the same decoy) comes from the engine's mapping,
// within a call and, via priorMapping, across calls. An explicit numeric seed
// switches to a repeatable generator; it exists for tests.

import type { EntityType } from './types';

const POOL_WORDS = 256;
let pool: Uint32Array | null = null;
let poolPos = POOL_WORDS;

/**
 * A () => number in [0, 1) backed by globalThis.crypto.getRandomValues. Words are
 * pooled and the buffer is refilled on demand. Throws if the API is unavailable
 * (there is deliberately no weaker fallback).
 */
export function cryptoRng(): () => number {
  const c = (globalThis as { crypto?: { getRandomValues?: (a: Uint32Array) => Uint32Array } }).crypto;
  if (!c || typeof c.getRandomValues !== 'function') {
    throw new Error('crypto.getRandomValues is unavailable; cannot generate random decoys');
  }
  return () => {
    if (pool === null || poolPos >= POOL_WORDS) {
      pool = pool ?? new Uint32Array(POOL_WORDS);
      c.getRandomValues!(pool);
      poolPos = 0;
    }
    return pool[poolPos++] / 4294967296;
  };
}

function xfnv1a(str: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function mulberry32(a: number): () => number {
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function rngFor(type: EntityType, original: string, seed = 0): () => number {
  return mulberry32(xfnv1a(`${type}:${original}`) ^ (seed | 0));
}

const pick = <T>(rng: () => number, arr: T[]): T => arr[Math.floor(rng() * arr.length)];
const int = (rng: () => number, lo: number, hi: number) => lo + Math.floor(rng() * (hi - lo + 1));

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const DIGIT = '0123456789';
const HEXLC = '0123456789abcdef';

/** Replace each char with a random one of the same class; keep separators/length/shape. */
function mimic(value: string, rng: () => number, hexAware = false): string {
  let out = '';
  for (const ch of value) {
    if (ch >= '0' && ch <= '9') out += DIGIT[int(rng, 0, 9)];
    else if (ch >= 'a' && ch <= 'z') out += hexAware && ch <= 'f' ? HEXLC[int(rng, 0, 15)] : LOWER[int(rng, 0, 25)];
    else if (ch >= 'A' && ch <= 'Z') out += UPPER[int(rng, 0, 25)];
    else out += ch; // keep '-', ':', '.', '_', '/', etc.
  }
  return out;
}

const FIRST = ['Alex', 'Jordan', 'Riley', 'Casey', 'Morgan', 'Taylor', 'Sam', 'Jamie', 'Avery', 'Quinn', 'Drew', 'Reese'];
const LAST = ['Rivera', 'Chen', 'Nguyen', 'Patel', 'Kim', 'Garcia', 'Okafor', 'Larsen', 'Romano', 'Haddad', 'Novak', 'Flores'];
const ORGS = ['Acme Corp', 'Initech', 'Globex', 'Umbra Systems', 'Cygnus Labs', 'Northwind Traders', 'Soylent Inc', 'Hooli', 'Vandelay Industries', 'Stark Solutions'];
const HOST_LABELS = ['acme', 'contoso', 'northwind', 'globex', 'umbra', 'initech'];

function luhnDigit(digits: string): string {
  let sum = 0;
  // digits are the n-1 leading digits; check digit makes total % 10 === 0
  const rev = digits.split('').reverse();
  for (let i = 0; i < rev.length; i++) {
    let d = rev[i].charCodeAt(0) - 48;
    if (i % 2 === 0) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return String((10 - (sum % 10)) % 10);
}

/** The host of an http(s) URL, or null if there is no plain host. */
const URL_HOST = /^https?:\/\/([\p{L}\p{M}\p{N}._-]+?)\.?(?::\d*)?(?:[/?#]|$)/iu;
/** A bare host name, optionally with a port. */
const BARE_HOST = /^([\p{L}\p{M}\p{N}._-]+?)\.?(?::\d*)?$/iu;

/** Is this host in a reserved name: example.com/.org/.net (or below), or under .test? */
function isReservedHost(host: string | undefined): boolean {
  if (host === undefined) return false;
  const h = host.toLowerCase();
  return (
    ['example.com', 'example.org', 'example.net'].some((d) => h === d || h.endsWith(`.${d}`)) || h.endsWith('.test')
  );
}

/**
 * Is this detected value one of OUR OWN reserved-range decoys? Used by scanners
 * (e.g. the Claude Code output guard) so already-sanitized text isn't flagged
 * as leaking secrets. Only types whose decoys are structurally recognizable are
 * covered — reserved doc ranges that real-world data can't legitimately use.
 * Conservative by design: a `false` here just means "treat as sensitive".
 * URLs and hostnames are judged by their parsed host alone.
 */
export function isLikelyDecoy(type: EntityType, value: string): boolean {
  switch (type) {
    case 'IPV4':
      return /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/.test(value); // RFC 5737
    case 'IPV6':
      return /^2001:db8:/i.test(value); // RFC 3849
    case 'EMAIL':
      return /@(?:[a-z0-9-]+\.)*example\.(?:com|org|net)$|@[a-z0-9-]+\.test$/i.test(value); // RFC 2606
    case 'HOSTNAME':
      return isReservedHost(BARE_HOST.exec(value)?.[1]); // RFC 2606
    case 'URL':
      return isReservedHost(URL_HOST.exec(value)?.[1]); // RFC 2606
    case 'SSN':
      return /^9\d{2}-\d{2}-\d{4}$/.test(value); // area 900-999 never issued
    case 'PHONE':
      return /555-?01\d{2}$/.test(value); // 555-0100..0199 reserved for fiction
    default:
      return false; // mimic-style decoys (keys, hashes, cards) are indistinguishable
  }
}

// One pattern per type whose realistic decoys come from a short list. They have
// no word boundaries, because restoring replaces a decoy inside other text too.
const LISTED_DECOYS: Array<[EntityType, RegExp]> = [
  ['IPV4', /(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}/g],
  ['PHONE', /\(\d{3}\) 555-01\d{2}/g],
  ['SSN', /9\d{2}-\d{2}-\d{4}/g],
  [
    'EMAIL',
    new RegExp(`(?:${FIRST.join('|')})\\.(?:${LAST.join('|')})\\d*@example\\.(?:com|org|net)`.toLowerCase(), 'g'),
  ],
  ['HOSTNAME', new RegExp(`(?:www\\.)?(?:${HOST_LABELS.join('|')})(?:-\\d+)?\\.example\\.(?:com|org|net)`, 'g')],
  ['PERSON', new RegExp(`(?:${FIRST.join('|')}) (?:${LAST.join('|')})`, 'g')],
  ['CASE_NAME', new RegExp(`(?:${LAST.join('|')}) v\\. (?:${LAST.join('|')})`, 'g')],
  ['ORG', new RegExp(ORGS.join('|'), 'g')],
];

/**
 * Every value in `text` that the generator above could have issued for a type
 * with a short list of decoys, whatever surrounds it.
 */
export function findListedDecoys(text: string): Array<{ type: EntityType; value: string; start: number; end: number }> {
  return LISTED_DECOYS.flatMap(([type, re]) =>
    [...text.matchAll(re)].map((m) => ({ type, value: m[0], start: m.index, end: m.index + m[0].length })),
  );
}

/**
 * Produce a realistic, reserved-range fake for a given match.
 * seed undefined → drawn from crypto.getRandomValues; a number → repeatable.
 */
export function generateRealistic(type: EntityType, original: string, seed?: number): string {
  const rng = seed === undefined ? cryptoRng() : rngFor(type, original, seed);
  switch (type) {
    case 'IPV4': {
      const blocks = ['192.0.2', '198.51.100', '203.0.113'];
      return `${pick(rng, blocks)}.${int(rng, 1, 254)}`;
    }
    case 'IPV6':
      return `2001:db8:${mimic('0000:0000:0000:0000', rng, true).slice(0, 9)}::${int(rng, 1, 9999)}`;
    case 'MAC':
      return mimic('00:00:00:00:00:00', rng, true);
    case 'EMAIL': {
      const host = pick(rng, ['example.com', 'example.org', 'example.net']);
      return `${pick(rng, FIRST).toLowerCase()}.${pick(rng, LAST).toLowerCase()}@${host}`;
    }
    case 'PHONE': {
      const area = int(rng, 200, 989);
      const line = int(rng, 100, 199); // 555-01xx reserved for fiction
      return `(${area}) 555-0${line}`;
    }
    case 'SSN':
      return `9${int(rng, 0, 9)}${int(rng, 0, 9)}-${int(rng, 10, 99)}-${int(rng, 1000, 9999)}`;
    case 'CREDIT_CARD': {
      const nDigits = (original.match(/\d/g) || []).length || 16;
      let body = '4'; // Visa test BIN
      while (body.length < nDigits - 1) body += int(rng, 0, 9);
      return body + luhnDigit(body);
    }
    case 'PERSON':
      return `${pick(rng, FIRST)} ${pick(rng, LAST)}`;
    case 'ORG':
      return pick(rng, ORGS);
    case 'CASE_NUMBER':
      // Keep the structure (office:yy-type-number-initials); randomize only digits and judge initials.
      return original.replace(/\d/g, () => DIGIT[int(rng, 0, 9)]).replace(/[A-Z]/g, () => UPPER[int(rng, 0, 25)]);
    case 'CASE_NAME':
      return /^In re/i.test(original)
        ? `In re ${pick(rng, FIRST)} ${pick(rng, LAST)}`
        : `${pick(rng, LAST)} v. ${pick(rng, LAST)}`;
    case 'AWS_KEY': {
      const cs = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; // base32-ish, like a real key body
      let s = original.startsWith('ASIA') ? 'ASIA' : 'AKIA'; // temporary keys stay temporary
      for (let i = 0; i < 16; i++) s += cs[int(rng, 0, cs.length - 1)];
      return s;
    }
    case 'JWT':
    case 'API_KEY':
    case 'HASH':
    case 'UUID':
      return mimic(original, rng, type === 'HASH' || type === 'UUID');
    case 'URL':
      return `https://example.com/${mimic('xxxxxxxx', rng)}`;
    case 'HOSTNAME': {
      // Always resolve to a reserved example.* domain so the decoy can't be a real site.
      const label = pick(rng, HOST_LABELS);
      const tld = pick(rng, ['example.com', 'example.org', 'example.net']);
      return (original.toLowerCase().startsWith('www.') ? 'www.' : '') + `${label}.${tld}`;
    }
    case 'PATH':
      return original.replace(/[^/\\.:]+/g, (seg) => (seg.length > 1 ? mimic(seg, rng) : seg));
    case 'PRIVATE_KEY':
      // Truncated key (no END line): keep the BEGIN line, mimic all that follows.
      if (!/-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(original)) {
        return original.replace(
          /^(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)([\s\S]*)$/,
          (_, head: string, body: string) => head + mimic(body, rng),
        );
      }
      // Keep the BEGIN/END armor lines so the decoy still reads as a key block;
      // mimic only the body between them.
      return original.replace(
        /^(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)([\s\S]*?)(-----END [A-Z0-9 ]*PRIVATE KEY-----)$/,
        (_, head: string, body: string, foot: string) => head + mimic(body, rng) + foot,
      );
    default:
      return mimic(original, rng);
  }
}

/**
 * A decoy for when a type's realistic pool has run dry. Several pools are small
 * (18 hostnames, 10 orgs, 144 people, 762 RFC 5737 IPs), so ordinary inputs
 * exhaust them. `n` is a per-type counter, so successive calls are always
 * unique. Types whose decoys can carry a counter keep their recognizable shape
 * (an example.* domain stays an example.* domain); types where a counter would
 * make an invalid or real-looking value (IPs, phones, SSNs, cards…) become a
 * «TYPE_n» token instead.
 */
export function widenDecoy(type: EntityType, base: string, n: number): string {
  switch (type) {
    case 'HOSTNAME':
      return base.replace(/^((?:www\.)?[a-z]+)\./, `$1-${n}.`);
    case 'EMAIL':
      return base.replace('@', `${n}@`);
    case 'URL':
      return `${base}-${n}`;
    case 'PERSON':
    case 'ORG':
    case 'CASE_NAME':
      return `${base} ${n}`;
    default:
      return `«${type}_${n}»`;
  }
}
