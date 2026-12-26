import { describe, it, expect } from 'vitest';
import { detectAll } from './detectors';
import { engine } from './engine';

const LENGTH = 80_000;
const LIMIT_MS = 5_000;
const TIMEOUT = 120_000;

/** `unit` repeated and cut to exactly `length` characters. */
const fill = (unit: string, length = LENGTH) => unit.repeat(Math.ceil(length / unit.length)).slice(0, length);

const timed = (src: string) => {
  const started = Date.now();
  const result = engine.sanitize(src);
  const elapsed = Date.now() - started;
  expect(elapsed, `took ${elapsed} ms`).toBeLessThan(LIMIT_MS);
  return result;
};

const of = (text: string, detector: string) => detectAll(text).filter((m) => m.detector === detector);
const values = (text: string, detector: string) => of(text, detector).map((m) => m.value);

describe('long repetitive input', () => {
  const unchanged: Array<[string, string]> = [
    ['AC1: repeated "a."', fill('a.')],
    ['AC2: repeated "a-"', fill('a-')],
    ['AC3: "xoxb-" then repeated "a-"', 'xoxb-' + fill('a-', LENGTH - 5)],
    ['AC5: repeated "a@a."', fill('a@a.')],
    ['repeated "a.-"', fill('a.-')],
    ['repeated "a-."', fill('a-.')],
    ['repeated "a.."', fill('a..')],
    ['repeated "-a"', fill('-a')],
    ['repeated ".a"', fill('.a')],
    ['repeated "a+"', fill('a+')],
    ['repeated "a_."', fill('a_.')],
  ];

  for (const [label, src] of unchanged) {
    it(
      `finishes in time and changes nothing: ${label}`,
      () => {
        expect(src).toHaveLength(LENGTH);
        const r = timed(src);
        expect(r.sanitized === src).toBe(true);
        expect(r.mapping).toEqual([]);
      },
      TIMEOUT,
    );
  }

  it(
    'AC4: repeated JWT headers finish in time, map only JWTs and round-trip',
    () => {
      const src = fill('eyJ' + 'aaaaaaaaa.');
      const r = timed(src);
      expect(r.mapping.length).toBeGreaterThan(0);
      expect(r.mapping.every((m) => m.type === 'JWT')).toBe(true);
      expect(engine.desanitize(r.sanitized, r.mapping) === src).toBe(true);
    },
    TIMEOUT,
  );

  it(
    'AC7: values after a long run are still found',
    () => {
      const src = 'a.'.repeat(40_000) + ' mail bob@corp.io or see www.example-corp.com';
      const r = timed(src);
      const found = r.mapping.map((m) => [m.type, m.original]);
      expect(found).toContainEqual(['EMAIL', 'bob@corp.io']);
      expect(found).toContainEqual(['HOSTNAME', 'www.example-corp.com']);
      expect(engine.desanitize(r.sanitized, r.mapping) === src).toBe(true);
    },
    TIMEOUT,
  );
});

describe('AC8: hostnames', () => {
  const whole = [
    'www.foo.com',
    'example-corp.com',
    'ecf.utd.uscourts.gov',
    'Foo--Bar.CO',
    'a'.repeat(63) + '.com',
    'b'.repeat(70) + '.com',
    'a.'.repeat(200) + 'example.com',
  ];
  for (const host of whole) {
    it(`matches the whole of ${host.slice(0, 30)} (${host.length} chars)`, () => {
      expect(of(host, 'website')).toEqual([
        { type: 'HOSTNAME', value: host, start: 0, end: host.length, confidence: 0.62, detector: 'website' },
      ]);
    });
  }

  const inContext: Array<[string, string[]]> = [
    ['_dmarc.example.com', ['example.com']],
    ['foo-.bar.com', ['bar.com']],
    ['a..b.com', ['b.com']],
    ['a.-b.com', ['b.com']],
    ['x.com,y.org', ['x.com', 'y.org']],
    // rejected by `validate`, and skipped as a whole
    ['1.2.example.com', []],
    ['1.2.example.com then ok.org', ['ok.org']],
  ];
  for (const [src, expected] of inContext) {
    it(`in ${src}`, () => {
      expect(values(src, 'website')).toEqual(expected);
      for (const m of of(src, 'website')) expect(src.slice(m.start, m.end)).toBe(m.value);
    });
  }
});

describe('AC9: emails', () => {
  for (const email of ['jane.doe+tag@corp-mail.com', 'a_b%c@sub.corp.io', 'l'.repeat(100) + '@corp.io']) {
    it(`matches the whole of ${email.slice(0, 30)} (${email.length} chars)`, () => {
      expect(of(email, 'email')).toEqual([
        { type: 'EMAIL', value: email, start: 0, end: email.length, confidence: 0.95, detector: 'email' },
      ]);
    });
  }

  it('finds both addresses in a@b.com.c@d.com', () => {
    expect(of('a@b.com.c@d.com', 'email').map((m) => [m.value, m.start, m.end])).toEqual([
      ['a@b.com', 0, 7],
      ['.c@d.com', 7, 15],
    ]);
  });
});

describe('AC10: connection strings', () => {
  it('matches only the password', () => {
    const password = 'Hunter2' + 'Secret';
    const src = `postgres://admin:${password}@db.internal:5432/prod`;
    const found = of(src, 'uri-password');
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ type: 'SECRET', value: password, confidence: 0.96 });
    expect(src.slice(found[0].start, found[0].end)).toBe(password);
  });

  it('gives nothing for a URI without a password', () => {
    expect(of('see https://host/path and git+ssh://user@host', 'uri-password')).toEqual([]);
  });
});

describe('AC11: long tokens', () => {
  const slack = 'xox' + 'b-' + ['123456789012', '1234567890123', 'aB3dE6gH9jK2mN5pQ8sT1vW4'].join('-');
  const part = 'Ab3_'.repeat(500);
  const jwt = ['ey' + 'J' + part, 'ey' + 'J' + part, part].join('.');

  for (const [label, token] of [
    ['Slack token', slack],
    ['JWT', jwt],
  ]) {
    it(`${label} is one mapping entry and round-trips`, () => {
      const src = `token ${token} here`;
      const r = engine.sanitize(src);
      expect(r.mapping).toHaveLength(1);
      expect(r.mapping[0].original).toBe(token);
      expect(r.sanitized).not.toContain(token);
      expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
    });
  }
});

describe('AC12: same results as the reference patterns', () => {
  type Triple = [string, number, number];

  const reference: Record<string, (s: string) => Triple[]> = {
    email: (s) =>
      [...s.matchAll(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g)].map((m) => [
        m[0],
        m.index!,
        m.index! + m[0].length,
      ]),
    website: (s) =>
      [
        ...s.matchAll(
          /\b(?:www\.)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|org|net|edu|io|co|us|uk|ca|gov|mil|info|biz|dev|app|courts|uscourts\.gov)\b/gi,
        ),
      ]
        .filter((m) => /[a-z]/i.test(m[0]) && !/^\d+\./.test(m[0]))
        .map((m) => [m[0], m.index!, m.index! + m[0].length]),
    'uri-password': (s) =>
      [...s.matchAll(/\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:([^\s@/]+)@/gid)].map((m) => [
        m[1],
        m.indices![1]![0],
        m.indices![1]![1],
      ]),
  };

  const hits: Record<string, number> = {};

  /** The first string on which a detector and its reference differ, if any. */
  const differences = (inputs: Iterable<string>) => {
    for (const k of Object.keys(reference)) hits[k] = 0;
    for (const src of inputs) {
      const all = detectAll(src);
      for (const [detector, ref] of Object.entries(reference)) {
        const got = all.filter((m) => m.detector === detector).map((m) => [m.value, m.start, m.end]);
        const want = ref(src);
        hits[detector] += want.length;
        if (JSON.stringify(got) !== JSON.stringify(want)) return { src, detector, got, want };
      }
    }
    return null;
  };

  const PIECES = [
    'a', 'B', 'b1', '1', '.', '-', '_', '@', ':', '/', '://', '%', '+', ' ', '\n', 'é',
    'com', '.com', 'www.', '.gov', 'x-y', 'co',
    'WWW.', '.Uk', 'uscourts', '.io', '..', '.-', '-.', ',', '\t', 'http', '://u:', 'p@', '@b.org',
  ];

  function* random(count: number, seed: number) {
    let state = seed;
    // mulberry32
    const next = () => {
      state = (state + 0x6d2b79f5) | 0;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    for (let i = 0; i < count; i++) {
      let s = '';
      for (let n = 1 + Math.floor(next() * 30); n > 0; n--) s += PIECES[Math.floor(next() * PIECES.length)];
      yield s;
    }
  }

  /** Every string of up to `max` pieces, each placed in the given frame. */
  function* every(pieces: string[], max: number, frame: (s: string) => string) {
    let level = [''];
    for (let len = 1; len <= max; len++) {
      level = level.flatMap((s) => pieces.map((p) => s + p));
      for (const s of level) yield frame(s);
    }
  }

  it(
    'on 30,000 seeded random strings',
    () => {
      expect(differences(random(30_000, 20261226))).toBeNull();
      // the comparison is only meaningful if each pattern matched often
      for (const k of Object.keys(reference)) expect(hits[k], k).toBeGreaterThan(100);
    },
    TIMEOUT,
  );

  it(
    'on every short string before a top-level domain',
    () => {
      expect(differences(every(['a', '1', '.', '-', '_', '@', 'é'], 5, (s) => s + '.com'))).toBeNull();
      expect(differences(every(['a', '1', '.', '-', '_', '@', 'é'], 5, (s) => 'x@' + s + 'co'))).toBeNull();
    },
    TIMEOUT,
  );

  it(
    'on every short string before and inside a connection string',
    () => {
      const pieces = ['a', '1', '.', '-', '+', '_', 'é', ':', '/', '@'];
      expect(differences(every(pieces, 4, (s) => s + '://u:pw@h'))).toBeNull();
      expect(differences(every(pieces, 4, (s) => 'db://u' + s + 'pw@h'))).toBeNull();
    },
    TIMEOUT,
  );
});

describe('AC13: empty input and repeated calls', () => {
  it('returns no matches for empty input', () => {
    expect(detectAll('')).toEqual([]);
  });

  it('gives equal results on repeated and interleaved calls', () => {
    const src = 'bob@corp.io www.foo.com db://u:pw@h trailing.run-';
    const first = detectAll(src);
    detectAll('zz.example.org a@b.co');
    expect(detectAll(src)).toEqual(first);
    expect(detectAll(src)).toEqual(first);
  });
});
