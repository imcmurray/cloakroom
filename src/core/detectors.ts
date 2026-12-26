// Pattern detectors. Each yields RawMatch[]; resolveOverlaps() combines them.
// Ordering note: high-specificity detectors (AWS key, JWT, UUID) get higher
// confidence than greedy generic ones (HASH, PATH) so they win overlaps; secrets,
// URLs, keys, JWTs and custom terms keep their whole span.

import type { EntityType, RawMatch, CustomTerm } from './types';

interface DetectorDef {
  type: EntityType;
  name: string;
  re: RegExp; // MUST be global
  confidence: number;
  validate?: (m: string) => boolean;
  /** Replace only this capture group (needs the `d` flag), e.g. the value in `password=…`.
   *  A match where the group did not take part only moves the scan forward. */
  group?: number;
}

function luhnValid(value: string): boolean {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

// Comprehensive IPv6 matcher (full, leading/trailing ::, and all compressed forms).
// Longer branches first so the engine matches the whole address, not a prefix.
function IPV6_RE(): RegExp {
  const H = '[0-9a-fA-F]{1,4}';
  const body = [
    `(?:${H}:){7}${H}`, // 1:2:3:4:5:6:7:8
    `(?:${H}:){1,7}:`, // 1::  ...  1:2:3:4:5:6:7::
    `(?:${H}:){1,6}:${H}`, // 1::8 ... 1:2:3:4:5:6::8
    `(?:${H}:){1,5}(?::${H}){1,2}`, // 1::7:8 ...
    `(?:${H}:){1,4}(?::${H}){1,3}`,
    `(?:${H}:){1,3}(?::${H}){1,4}`,
    `(?:${H}:){1,2}(?::${H}){1,5}`,
    `${H}:(?::${H}){1,6}`, // 1::3:4:5:6:7:8
    `:(?:(?::${H}){1,7}|:)`, // ::2:3:4:5:6:7:8 / ::
  ].join('|');
  // Lookarounds (not \b) so leading-"::" forms match and we don't split on ':'.
  return new RegExp(`(?<![\\w:])(?:${body})(?![\\w:])`, 'g');
}

// Key names that introduce a secret value in `key: value` / `key=value` text.
const SECRET_KEY = '(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)';

// The email, website and uri-password patterns are `\b(?:(wanted)|whole run)`.
// The second branch steps over a run that holds no match, so each run is read a
// fixed number of times. Group 1 is set only when the first branch matched.
const HOST_LABEL = '[a-z0-9](?:[a-z0-9-]*[a-z0-9])?';
const HOST_TLD = '(?:com|org|net|edu|io|co|us|uk|ca|gov|mil|info|biz|dev|app|courts|uscourts\\.gov)';
const WEBSITE = `(?:www\\.)?(?:${HOST_LABEL}\\.)+${HOST_TLD}\\b`;
// The last part starts with a letter or digit, so `b.com` in `a.-b.com` is still reached.
const HOST_RUN = `(?=[a-z0-9])(?:${HOST_LABEL}\\.)*(?:[a-z0-9][a-z0-9-]*)?`;

// Order matters only for readability; confidence drives conflict resolution.
const DETECTORS: DetectorDef[] = [
  { type: 'AWS_KEY', name: 'aws-access-key', confidence: 0.99, re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  // Federal CM/ECF case numbers: office:yy-type-number(-judge initials), e.g. 2:23-cv-00456-DBB
  { type: 'CASE_NUMBER', name: 'fed-case-no', confidence: 0.93, re: /\b\d:\d{2}-[a-z]{2}-\d{3,6}(?:-[A-Za-z]{1,4})*\b/g },
  // Bankruptcy / adversary short form, e.g. 23-12345 or 23-02001
  { type: 'CASE_NUMBER', name: 'bk-case-no', confidence: 0.55, re: /\b\d{2}-\d{5}\b/g },
  // Captions: "Smith v. Jones" / "Smith vs. Jones"
  { type: 'CASE_NAME', name: 'caption-v', confidence: 0.82, re: /\b[A-Z][A-Za-z.'&-]+(?: [A-Z][A-Za-z.'&-]+){0,3} vs?\.? [A-Z][A-Za-z.'&-]+(?: [A-Z][A-Za-z.'&-]+){0,3}\b/g },
  // Bankruptcy captions: "In re Doe"
  { type: 'CASE_NAME', name: 'caption-inre', confidence: 0.75, re: /\bIn re:? [A-Z][A-Za-z.'&-]+(?: [A-Z][A-Za-z.'&-]+){0,3}\b/g },
  { type: 'JWT', name: 'jwt', confidence: 0.97, re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { type: 'API_KEY', name: 'prefixed-secret', confidence: 0.95, re: /\b(?:sk|pk|rk|sk-live|sk-test|ghp|gho|ghu|ghs|ghr|xox[baprs])[-_][A-Za-z0-9]{16,}\b/g },
  // Vendor tokens whose bodies carry their own - / _ separators, which the
  // pattern above can't span (it missed every one of these).
  { type: 'API_KEY', name: 'anthropic-openai-key', confidence: 0.97, re: /\bsk-(?:ant|proj|svcacct|admin)-[A-Za-z0-9_-]{20,}/g },
  { type: 'API_KEY', name: 'stripe-key', confidence: 0.97, re: /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b/g },
  { type: 'API_KEY', name: 'github-pat', confidence: 0.97, re: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  { type: 'API_KEY', name: 'gitlab-pat', confidence: 0.97, re: /\bglpat-[A-Za-z0-9_-]{20,}/g },
  { type: 'API_KEY', name: 'npm-token', confidence: 0.97, re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { type: 'API_KEY', name: 'google-api-key', confidence: 0.97, re: /\bAIza[0-9A-Za-z_-]{35}(?![\w-])/g },
  // Slack bodies are hyphen-separated; the length and digit minimums skip
  // documentation placeholders such as `xoxb-your-token-here`.
  {
    type: 'API_KEY',
    name: 'slack-token',
    confidence: 0.97,
    re: /\bxox[abprs](?:-[A-Za-z0-9]+){2,}/g,
    validate: (m) => m.length >= 25 && m.replace(/\D/g, '').length >= 8,
  },
  // `password=…`, `"client_secret": "…"`, `DB_PASSWORD: …`, `aws_secret_access_key = …`.
  // Only the VALUE is replaced, so the key name stays readable for the model.
  // In escaped JSON (`\"password\":\"…\"`) group 1 is the k backslashes before the
  // opening quote. A run of r backslashes before a `"` closes the value when
  // r ≡ k (mod 2(k+1)) and is an escaped quote inside it when r ≡ 2k+1; any
  // other run means no match. The value is kept as written, still escaped.
  // Quoted values may hold any character; unquoted ones skip what is plainly
  // code (`token: string`, `pass = prompt(…)`, `$VAR` / `${VAR}` / `process.env.X`) so
  // the guard doesn't deny every source file that declares a `token` field.
  {
    type: 'SECRET',
    name: 'secret-assignment-quoted',
    confidence: 0.85,
    group: 2,
    re: new RegExp(`${SECRET_KEY}["']?\\s*[:=]\\s*(["'\`])(?!\\$\\{)([^"'\`\\n«»]{6,})\\1`, 'gid'),
  },
  {
    type: 'SECRET',
    name: 'secret-assignment-escaped',
    confidence: 0.85,
    group: 2,
    re: new RegExp(
      SECRET_KEY +
        String.raw`(?:\\*["'])?\s*[:=]\s*(\\+)"(?!\$\{)([^\\"\n«»]*(?:(?:\\+(?![\\"])|(?:\1\1\\\\)*\1\1\\")[^\\"\n«»]*)*(?:\1\1\\\\)*)\1"`,
      'gid',
    ),
    validate: (m) => m.length >= 6,
  },
  {
    type: 'SECRET',
    name: 'secret-assignment',
    confidence: 0.85,
    group: 1,
    re: new RegExp(
      `${SECRET_KEY}(?:\\\\*["'])?\\s*[:=]\\s*(?!\\$|\\\\*["'\`]|process\\.env\\b|(?:string|number|boolean|undefined|null|unknown|true|false|any|never|void)\\b)([^\\s"'\`,;«»(){}<>\\[\\]]{6,})(?![\\w.(])`,
      'gid',
    ),
  },
  // Password in URI userinfo: postgres://user:PASSWORD@host. Outranks EMAIL,
  // which would otherwise claim `PASSWORD@host` and leave the shape garbled.
  { type: 'SECRET', name: 'uri-password', confidence: 0.96, group: 1, re: /\b(?:[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:([^\s@/]+)@|[a-z][a-z0-9+.-]*)/gid },
  { type: 'UUID', name: 'uuid', confidence: 0.9, re: /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g },
  { type: 'EMAIL', name: 'email', confidence: 0.95, group: 1, re: /\b(?:([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)|[A-Za-z0-9._%+-]+)/gd },
  { type: 'IPV4', name: 'ipv4', confidence: 0.9, re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g },
  {
    type: 'IPV6',
    name: 'ipv6',
    confidence: 0.85,
    // Full + all compressed (::) forms. Bounded by non-hex/non-colon so it grabs the
    // WHOLE address (no partial `fe80::` leaks) and won't fire on clock times like
    // 14:22:01 (3 single-colon groups is not a valid IPv6 shape, so nothing matches).
    re: IPV6_RE(),
    // Guard against a bare "::" with no hex at all.
    validate: (m) => /[0-9a-fA-F]/.test(m.replace(/:/g, '')),
  },
  { type: 'MAC', name: 'mac', confidence: 0.88, re: /\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b/g },
  { type: 'SSN', name: 'ssn', confidence: 0.8, re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g },
  // Anchored to start AND end on a digit so a trailing space/hyphen is never
  // swallowed into the match (which would mash the decoy into the next word).
  { type: 'CREDIT_CARD', name: 'credit-card', confidence: 0.92, re: /\b\d(?:[ -]?\d){12,18}\b/g, validate: luhnValid },
  { type: 'PHONE', name: 'phone', confidence: 0.6, re: /(?:\+?\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b/g },
  { type: 'URL', name: 'url', confidence: 0.7, re: /\bhttps?:\/\/[^\s<>"'`]+/g },
  // Bare websites / hostnames, e.g. www.foo.com, example-corp.com, ecf.utd.uscourts.gov
  {
    type: 'HOSTNAME',
    name: 'website',
    confidence: 0.62,
    group: 1,
    re: new RegExp(`\\b(?:(${WEBSITE})|${HOST_RUN})`, 'gid'),
    validate: (m) => /[a-z]/i.test(m) && !/^\d+\./.test(m),
  },
  { type: 'PATH', name: 'win-path', confidence: 0.6, re: /\b[A-Za-z]:\\(?:[^\s\\/:*?"<>|]+\\?)+/g },
  { type: 'PATH', name: 'unix-path', confidence: 0.55, re: /(?:\/(?:home|users|var|etc|opt|srv|mnt|root|usr)\/)[^\s:()"'`]+/gi },
  { type: 'HASH', name: 'hex-hash', confidence: 0.5, re: /\b[0-9a-f]{32}(?:[0-9a-f]{8}(?:[0-9a-f]{24})?)?\b/g, validate: (m) => [32, 40, 64].includes(m.length) },
];

function runDetector(text: string, d: DetectorDef): RawMatch[] {
  const out: RawMatch[] = [];
  d.re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = d.re.exec(text)) !== null) {
    if (m.index === d.re.lastIndex) d.re.lastIndex++; // zero-width guard
    if (d.group && m[d.group] === undefined) continue;
    const value = d.group ? m[d.group] : m[0];
    const start = d.group ? m.indices![d.group]![0] : m.index;
    if (d.validate && !d.validate(value)) continue;
    out.push({ type: d.type, value, start, end: start + value.length, confidence: d.confidence, detector: d.name });
  }
  return out;
}

/**
 * PEM private keys, complete or cut off before the END line. Not a DETECTORS
 * entry because a single lazy regex rescans to the end of the input for every
 * BEGIN that has no END; this stays linear.
 */
function detectPrivateKeys(text: string): RawMatch[] {
  // Created per call: these carry lastIndex state.
  const begin = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
  const end = /-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
  const headerBreak = /[ \t]*\r?\n/y;
  // Group 1 runs up to the last base64 character; group 2 is the base64 alone.
  const bodyLine = /([ \t]*([A-Za-z0-9+/]+={0,2}))[ \t]*(?:\r?\n|$)/y;

  /** Where a truncated key's body ends, or null if no key body follows the header. */
  const truncatedEnd = (from: number): number | null => {
    headerBreak.lastIndex = from;
    if (!headerBreak.test(text)) return null;
    let pos = headerBreak.lastIndex;
    let width = 0; // length of the first body line
    let last: number | null = null;
    for (;;) {
      bodyLine.lastIndex = pos;
      const line = bodyLine.exec(text);
      if (!line) return last;
      const run = line[2];
      if (last === null) {
        if (run.length < 16 || !/[A-Z]/.test(run)) return null;
        width = run.length;
      } else if (run.length !== width && !(/[A-Z]/.test(run) && /[a-z]/.test(run) && /\d/.test(run))) {
        // Keeps a short final line, but not words or paths that happen to be base64.
        return last;
      }
      last = pos + line[1].length;
      pos = bodyLine.lastIndex;
    }
  };

  const out: RawMatch[] = [];
  let noEndAhead = false; // once one END search fails, every later one would too
  let m: RegExpExecArray | null;
  while ((m = begin.exec(text)) !== null) {
    let stop: number | null = null;
    let detector = 'pem-private-key';
    if (!noEndAhead) {
      end.lastIndex = begin.lastIndex;
      if (end.test(text)) stop = end.lastIndex;
      else noEndAhead = true;
    }
    if (stop === null) {
      stop = truncatedEnd(begin.lastIndex);
      detector = 'pem-private-key-truncated';
    }
    if (stop === null) continue;
    out.push({ type: 'PRIVATE_KEY', value: text.slice(m.index, stop), start: m.index, end: stop, confidence: 0.99, detector });
    begin.lastIndex = stop;
  }
  return out;
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Literal user-declared terms (names, company, codenames) — highest confidence, matched verbatim. */
export function detectCustomTerms(text: string, terms: CustomTerm[]): RawMatch[] {
  const out: RawMatch[] = [];
  for (const t of terms) {
    if (!t.value) continue;
    const re = new RegExp(`(?<![\\w])${escapeRe(t.value)}(?![\\w])`, 'g');
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      out.push({
        type: t.type ?? 'CUSTOM',
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        confidence: 1, // user said so — never lose to a built-in
        detector: 'custom-term',
      });
      if (m.index === re.lastIndex) re.lastIndex++;
    }
  }
  return out;
}

export function detectAll(text: string, customTerms: CustomTerm[] = []): RawMatch[] {
  const matches = [...detectCustomTerms(text, customTerms)];
  for (const d of DETECTORS) matches.push(...runDetector(text, d));
  matches.push(...detectPrivateKeys(text));
  return matches;
}

/** `detector` value of a match that covers the leftover part of an overlapped match. */
export const OVERLAP_REMAINDER = 'overlap-remainder';

/** Types that keep their whole span when other matches overlap them (custom terms do too). */
const SPAN_KEEPING = new Set<EntityType>(['SECRET', 'URL', 'API_KEY', 'JWT', 'PRIVATE_KEY']);

/** Types whose leftover parts are covered in full, punctuation included (custom terms too). */
const COVERED_IN_FULL = new Set<EntityType>(['SECRET', 'API_KEY', 'JWT', 'PRIVATE_KEY']);

interface Candidate {
  match: RawMatch;
  spanKeeping: boolean;
}

/** Confidence, then longer span, then earlier start. */
function byConfidence(a: Candidate, b: Candidate): number {
  const x = a.match;
  const y = b.match;
  return y.confidence - x.confidence || y.end - y.start - (x.end - x.start) || x.start - y.start;
}

/** Longer span, then confidence, then earlier start. */
function byLength(a: Candidate, b: Candidate): number {
  const x = a.match;
  const y = b.match;
  return y.end - y.start - (x.end - x.start) || y.confidence - x.confidence || x.start - y.start;
}

/** Claim the match's span if no character of it is claimed yet. */
function claim(claimed: Uint8Array, m: RawMatch): boolean {
  if (claimed.subarray(m.start, m.end).includes(1)) return false;
  claimed.fill(1, m.start, m.end);
  return true;
}

/** The remainder match for `[start, end)` of `owner`, or null if nothing there needs cover. */
function remainder(owner: RawMatch, start: number, end: number): RawMatch | null {
  let value = owner.value.slice(start - owner.start, end - owner.start);
  if (!COVERED_IN_FULL.has(owner.type) && owner.detector !== 'custom-term') {
    // Leading schemes and separators stay readable (`@host`, `http://`).
    value = value.replace(/^https?:\/\//i, '').replace(/^[^\p{L}\p{N}]+/u, '');
  }
  if (!value) return null;
  return {
    type: owner.type,
    value,
    start: end - value.length,
    end,
    confidence: owner.confidence,
    detector: OVERLAP_REMAINDER,
  };
}

/**
 * Turn detector matches into sorted, non-overlapping ones that together cover
 * what the input matches covered.
 *
 * - Matches with the same span collapse to the most confident one.
 * - Whitelisted matches that win by confidence → length → start claim first.
 * - Span-keeping matches (secrets, URLs, keys, JWTs, custom terms) are taken
 *   next, longest first; then all others by confidence → length → start.
 * - What a dropped match covers that nothing else claimed becomes a remainder
 *   match (`OVERLAP_REMAINDER`).
 *
 * Whitelisted winners are included in the result; the caller filters them out.
 */
export function resolveOverlaps(matches: RawMatch[], whitelist: ReadonlySet<string> = new Set()): RawMatch[] {
  const spans = new Map<string, Candidate>();
  let size = 0;
  for (const m of matches) {
    size = Math.max(size, m.end);
    const key = `${m.start}:${m.end}`;
    const keeps = SPAN_KEEPING.has(m.type) || m.detector === 'custom-term';
    const same = spans.get(key);
    if (!same) {
      spans.set(key, { match: m, spanKeeping: keeps });
      continue;
    }
    if (m.confidence > same.match.confidence) same.match = m;
    same.spanKeeping ||= keeps;
  }
  const candidates = [...spans.values()];

  // Track claimed characters instead of testing each candidate against every
  // match already taken: that was quadratic, and a 60k-match log took 10 s —
  // long enough to push a Claude Code hook past its timeout.
  const claimed = new Uint8Array(size);
  const taken: RawMatch[] = [];

  const whitelisted = new Set<Candidate>();
  if (whitelist.size > 0) {
    const occupied = new Uint8Array(size);
    for (const c of [...candidates].sort(byConfidence)) {
      if (!claim(occupied, c.match) || !whitelist.has(c.match.value)) continue;
      claimed.fill(1, c.match.start, c.match.end);
      taken.push(c.match);
      whitelisted.add(c);
    }
  }

  const terms = new Uint8Array(size);
  for (const m of matches) {
    if (m.detector === 'custom-term') terms.fill(1, m.start, m.end);
  }

  const rest = candidates.filter((c) => !whitelisted.has(c));
  const ordered = [
    ...rest.filter((c) => c.spanKeeping).sort(byLength),
    ...rest.filter((c) => !c.spanKeeping).sort(byConfidence),
  ];
  const dropped: RawMatch[] = [];
  for (const { match: m } of ordered) {
    if (whitelist.has(m.value)) {
      // A custom term inside a whitelisted value is still replaced.
      const holdsTerm = m.detector !== 'custom-term' && terms.subarray(m.start, m.end).includes(1);
      if (!holdsTerm && claim(claimed, m)) taken.push(m);
    } else if (claim(claimed, m)) {
      taken.push(m);
    } else {
      dropped.push(m);
    }
  }

  // Each unclaimed run belongs to the first dropped match that reaches it.
  for (const m of dropped) {
    let pos = m.start;
    while (pos < m.end) {
      if (claimed[pos]) {
        pos++;
        continue;
      }
      const start = pos;
      while (pos < m.end && !claimed[pos]) claimed[pos++] = 1;
      const left = remainder(m, start, pos);
      if (left) taken.push(left);
    }
  }
  return taken.sort((a, b) => a.start - b.start);
}
