import { describe, it, expect } from 'vitest';
import { OVERLAP_REMAINDER, resolveOverlaps } from './detectors';
import { engine } from './engine';
import type { EntityType, RawMatch, SanitizeOptions } from './types';

const roundTrip = (src: string, options?: SanitizeOptions) => {
  const r = engine.sanitize(src, options);
  expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
  return r;
};

const term = (value: string) => ({ customTerms: [{ value }] });
const UUID = '3f2b8c1e-1111-4222-8333-abcdefabcdef';
const SIG = 'Qk9vS3JldFNpZw';
const URL_WITH_ID = `https://files.corp.io/dl/${UUID}?sig=${SIG}`;
const MODES = ['realistic', 'token'] as const;

describe('overlapping matches in sanitize', () => {
  it('AC1: a quoted secret containing a custom term is one match', () => {
    const r = roundTrip('password="Moss-Zebra-77-Quartz"', term('Moss'));
    for (const part of ['Moss', 'Zebra', 'Quartz']) expect(r.sanitized).not.toContain(part);
    expect(r.mapping.map((m) => [m.type, m.original])).toEqual([['SECRET', 'Moss-Zebra-77-Quartz']]);
  });

  it('AC2: a quoted secret containing an email is one match', () => {
    const r = roundTrip('password="hunter2@corp.io!Zebra77"');
    for (const part of ['hunter2', 'corp.io', 'Zebra77']) expect(r.sanitized).not.toContain(part);
    expect(r.mapping.map((m) => [m.type, m.original])).toEqual([['SECRET', 'hunter2@corp.io!Zebra77']]);
  });

  it('AC3: a URL containing a UUID is one match', () => {
    const r = roundTrip(URL_WITH_ID);
    expect(r.sanitized).not.toContain(SIG);
    expect(r.sanitized).not.toContain('files.corp.io');
    expect(r.mapping.map((m) => [m.type, m.original])).toEqual([['URL', URL_WITH_ID]]);
  });

  it('AC4: a short connection string keeps scheme, user, @ and host', () => {
    const r = roundTrip('postgres://user:pass@host');
    expect(r.sanitized).toMatch(/^postgres:\/\/user:[^\s:@/]+@host$/);
    expect(r.sanitized).not.toContain(':pass@');
  });

  for (const mode of MODES) {
    for (const host of ['db.corp.io', 'db.internal']) {
      it(`AC5/AC6: a connection string to ${host} stays readable (${mode})`, () => {
        const r = roundTrip(`postgres://user:Hunter2Secret@${host}:5432/prod`, { mode });
        expect(r.sanitized).toMatch(/^postgres:\/\/user:[^\s:@/]+@[^\s:@/]+:5432\/prod$/);
        expect(r.sanitized).not.toContain('Hunter2Secret');
        expect(r.sanitized).not.toContain(host);
        if (host === 'db.corp.io') {
          expect(r.mapping.map((m) => m.type).sort()).toEqual(['HOSTNAME', 'SECRET']);
        } else {
          expect(r.mapping.map((m) => m.type).sort()).toEqual(['EMAIL', 'SECRET']);
        }
      });
    }
  }

  it('AC7: a whitelisted value inside a quoted secret stays readable', () => {
    const r = roundTrip('password="Moss-10.20.30.40-Quartz77"', { whitelist: ['10.20.30.40'] });
    expect(r.sanitized).toBe('password="«SECRET_1»10.20.30.40«SECRET_2»"');
  });

  it('AC8: a whitelisted host inside a URL stays readable', () => {
    const r = roundTrip(`http://127.0.0.1:3000/cb?sig=${SIG}`, { whitelist: ['127.0.0.1'] });
    expect(r.sanitized.startsWith('http://127.0.0.1:')).toBe(true);
    expect(r.sanitized).not.toContain(SIG);
  });

  it('AC9: a whitelisted URL is unchanged', () => {
    const r = engine.sanitize(URL_WITH_ID, { whitelist: [URL_WITH_ID] });
    expect(r.sanitized).toBe(URL_WITH_ID);
    expect(r.mapping).toEqual([]);
  });

  it('AC10: a custom term inside a whitelisted URL is replaced', () => {
    const src = 'https://docs.corp.io/team/Moss/guide';
    const r = roundTrip(src, { whitelist: [src], ...term('Moss') });
    expect(r.sanitized).not.toContain('Moss');
  });

  it('AC11: a custom term inside an email leaves nothing of the email', () => {
    const r = roundTrip('mail jane.Moss@corp.io now', term('Moss'));
    for (const part of ['jane', 'Moss', 'corp.io']) expect(r.sanitized).not.toContain(part);
    expect(r.sanitized.startsWith('mail ')).toBe(true);
    expect(r.sanitized.endsWith(' now')).toBe(true);
  });

  const equalSpans: Array<[string, string, EntityType, string]> = [
    ['an email filling a quoted password', 'password="bob@corp.io"', 'EMAIL', 'bob@corp.io'],
    ['a UUID assigned to token=', `token=${UUID}`, 'UUID', UUID],
    ['a vendor key assigned to token=', `token=${'sk_' + 'live_' + 'Z7y6'.repeat(6)}`, 'API_KEY', 'sk_' + 'live_' + 'Z7y6'.repeat(6)],
  ];
  for (const [label, src, type, original] of equalSpans) {
    it(`AC12: equal spans keep the higher-confidence type: ${label}`, () => {
      const r = roundTrip(src);
      expect(r.mapping.map((m) => [m.type, m.original])).toEqual([[type, original]]);
    });
  }

  it('AC14: a two-character remainder restores when its text is common', () => {
    const src = 'a@ a@ a@ mail a@corp.io then a@ a@';
    const r = roundTrip(src, term('corp.io'));
    expect(r.sanitized).not.toContain('corp.io');
    const rest = r.mapping.find((m) => m.original === 'a@');
    expect(rest?.type).toBe('EMAIL');
    expect(rest?.placeholder).toMatch(/^«EMAIL_\d+»$/);
    expect(r.sanitized.startsWith('a@ a@ a@ mail «EMAIL_')).toBe(true);
    expect(r.sanitized.endsWith(' then a@ a@')).toBe(true);
  });

  it('rule 6: a repeated remainder reuses its token placeholder', () => {
    const r = roundTrip('jane.Moss@corp.io and jane.Moss@corp.io', term('Moss'));
    // the host is a match of its own; only the local part is left over
    const rest = r.mapping.filter((m) => m.type === 'EMAIL');
    expect(rest.map((m) => [m.original, m.count])).toEqual([['jane.', 2]]);
    expect(rest[0].placeholder).toMatch(/^«EMAIL_\d+»$/);
    expect(r.sanitized.split(rest[0].placeholder)).toHaveLength(3);
    expect(r.sanitized).not.toContain('corp.io');
  });

  it('rule 7: a disabled type neither wins nor leaves a remainder', () => {
    const r = roundTrip(URL_WITH_ID, { enabledTypes: ['UUID'] });
    expect(r.mapping.map((m) => [m.type, m.original])).toEqual([['UUID', UUID]]);
  });

  it('rule 7: a match below minConfidence neither wins nor leaves a remainder', () => {
    const r = roundTrip(URL_WITH_ID, { minConfidence: 1.01, ...term('files') });
    expect(r.mapping.every((m) => m.original === 'files')).toBe(true);
  });

  it('rule 8: a custom term inside a URL is covered by the URL', () => {
    const src = 'https://wiki.corp.io/team/Moss/plan';
    const r = roundTrip(src, term('Moss'));
    expect(r.mapping.map((m) => [m.type, m.original])).toEqual([['URL', src]]);
  });

  const urls: Array<[string, string]> = [
    ['userinfo', 'https://admin:Hunter2Secret@files.corp.io/x'],
    ['an IP', 'http://10.20.30.40/admin/panel'],
    ['an email', 'https://files.corp.io/u?mail=bob@corp.io&x=1'],
  ];
  for (const [label, url] of urls) {
    it(`rule 10: a URL containing ${label} is one URL match`, () => {
      const r = roundTrip(`see ${url} today`);
      expect(r.mapping.map((m) => [m.type, m.original])).toEqual([['URL', url]]);
    });
  }

  it('rule 14: earlier calls do not change later results', () => {
    const src = 'mail jane.Moss@corp.io now';
    const options: SanitizeOptions = { mode: 'token', ...term('Moss') };
    const first = engine.sanitize(src, options).sanitized;
    engine.sanitize(URL_WITH_ID, { whitelist: [URL_WITH_ID] });
    expect(engine.sanitize(src, options).sanitized).toBe(first);
  });

  it('AC15: 20k lines of overlapping matches finish in time', () => {
    const src = Array.from({ length: 20000 }, (_, i) => {
      const n = i.toString(16).padStart(12, '0');
      return `https://files.corp.io/u/3f2b8c1e-1111-4222-8333-${n}?m=user${i}@corp.io password="Moss-Zebra-${i}-Quartz"`;
    }).join('\n');
    const t = Date.now();
    const r = engine.sanitize(src, term('Moss'));
    expect(Date.now() - t).toBeLessThan(10000);
    // Whole phrases: 20k random decoys can contain a short word by chance.
    for (const part of ['files.corp.io', '3f2b8c1e-1111', '@corp.io', 'Moss-Zebra', '-Quartz']) {
      expect(r.sanitized.includes(part), part).toBe(false);
    }
  }, 60000);
});

// `text` supplies each match's value, so offsets and values always agree.
const text = '0123456789abcdefghij5klmnopqrstuvwxyz';
const make =
  (src: string) =>
  (type: EntityType, start: number, end: number, confidence: number, detector = 'test'): RawMatch => ({
    type,
    value: src.slice(start, end),
    start,
    end,
    confidence,
    detector,
  });
const m = make(text);
const spans = (out: RawMatch[]) => out.map((x) => [x.type, x.start, x.end, x.detector]);

describe('resolveOverlaps', () => {
  it('AC13: a match crossing a URL leaves one remainder', () => {
    const url = m('URL', 0, 20, 0.8);
    const phone = m('PHONE', 15, 27, 0.9);
    expect(resolveOverlaps([phone, url])).toEqual([
      url,
      { type: 'PHONE', value: text.slice(20, 27), start: 20, end: 27, confidence: 0.9, detector: OVERLAP_REMAINDER },
    ]);
  });

  it('AC13: the result is sorted and the input is not mutated', () => {
    const input = [m('PHONE', 25, 35, 0.6), m('EMAIL', 12, 28, 0.9), m('URL', 0, 20, 0.5), m('UUID', 2, 8, 0.99)];
    const copy = structuredClone(input);
    const out = resolveOverlaps(input);
    expect(input).toEqual(copy);
    for (let i = 1; i < out.length; i++) expect(out[i].start).toBeGreaterThanOrEqual(out[i - 1].end);
    for (const x of out) expect(x.value).toBe(text.slice(x.start, x.end));
    // everything covered by any input match is still covered
    expect(out.map((x) => x.value).join('')).toBe(text.slice(0, 35));
  });

  it('AC13: empty input returns an empty list', () => {
    expect(resolveOverlaps([])).toEqual([]);
    expect(resolveOverlaps([], new Set(['x']))).toEqual([]);
  });

  it('rule 12: matches that do not overlap are returned as they are', () => {
    const a = m('EMAIL', 0, 5, 0.9);
    const b = m('PHONE', 5, 9, 0.6);
    expect(resolveOverlaps([b, a])).toEqual([a, b]);
  });

  it('rule 1: equal spans collapse to the first of the highest confidence', () => {
    const out = resolveOverlaps([m('HASH', 0, 10, 0.5), m('UUID', 0, 10, 0.9), m('PHONE', 0, 10, 0.9)]);
    expect(spans(out)).toEqual([['UUID', 0, 10, 'test']]);
  });

  it('rule 1: the survivor of an equal-span group counts as span-keeping', () => {
    const out = resolveOverlaps([m('SECRET', 0, 20, 0.6), m('EMAIL', 0, 20, 0.9), m('UUID', 5, 15, 0.99)]);
    expect(spans(out)).toEqual([['EMAIL', 0, 20, 'test']]);
  });

  it('rule 3: span-keeping matches are ranked by length before confidence', () => {
    const out = resolveOverlaps([m('API_KEY', 2, 12, 0.99), m('URL', 0, 20, 0.5)]);
    expect(spans(out)).toEqual([['URL', 0, 20, 'test']]);
  });

  it('rule 3: a custom term longer than a key inside it wins', () => {
    const out = resolveOverlaps([m('API_KEY', 2, 12, 0.99), m('CUSTOM', 0, 20, 1, 'custom-term')]);
    expect(spans(out)).toEqual([['CUSTOM', 0, 20, 'custom-term']]);
  });

  it('rule 11: a shorter span-keeping match crossing a longer one leaves a remainder', () => {
    const out = resolveOverlaps([m('SECRET', 15, 25, 0.9), m('URL', 0, 20, 0.5)]);
    expect(spans(out)).toEqual([
      ['URL', 0, 20, 'test'],
      ['SECRET', 20, 25, OVERLAP_REMAINDER],
    ]);
  });

  it('assumption 5: a span-keeping match beats a longer match of another type', () => {
    const out = resolveOverlaps([m('EMAIL', 5, 25, 0.99), m('SECRET', 0, 10, 0.6)]);
    expect(spans(out)).toEqual([
      ['SECRET', 0, 10, 'test'],
      ['EMAIL', 10, 25, OVERLAP_REMAINDER],
    ]);
  });

  it('rule 4: the first dropped match to reach a character owns it', () => {
    const out = resolveOverlaps([m('EMAIL', 5, 20, 0.7), m('PHONE', 5, 15, 0.8), m('URL', 0, 10, 0.9)]);
    expect(spans(out)).toEqual([
      ['URL', 0, 10, 'test'],
      ['PHONE', 10, 15, OVERLAP_REMAINDER],
      ['EMAIL', 15, 20, OVERLAP_REMAINDER],
    ]);
  });

  const trimmed = (src: string, loser: EntityType, winnerEnd: number, detector = 'test') => {
    const mk = make(src);
    const winner = mk('CUSTOM', 0, winnerEnd, 1, 'custom-term');
    const other = mk(loser, winnerEnd - 1, src.length, 0.5, detector);
    // the winner is longer than the other match, so it is selected first
    expect(winnerEnd).toBeGreaterThan(src.length - winnerEnd + 1);
    return resolveOverlaps([winner, other])
      .slice(1)
      .map((x) => x.value);
  };

  it('rule 5: other owners lose leading punctuation and keep the rest', () => {
    expect(trimmed('aaaaaaaaaaaa@-.b.c!', 'EMAIL', 12)).toEqual(['b.c!']);
    expect(trimmed('aaaaaaaaaaaa@éz', 'HOSTNAME', 12)).toEqual(['éz']);
    expect(trimmed('aaaaaaaaaaaa://@.', 'PATH', 12)).toEqual([]);
  });

  it('rule 5: a leading scheme is dropped from a URL remainder', () => {
    const lead = 'a'.repeat(20);
    expect(trimmed(`${lead}https://h.io`, 'URL', 20)).toEqual(['h.io']);
    expect(trimmed(`${lead}http://h.io`, 'URL', 20)).toEqual(['h.io']);
  });

  for (const type of ['SECRET', 'API_KEY', 'JWT', 'PRIVATE_KEY'] as const) {
    it(`rule 5: a ${type} remainder is covered in full`, () => {
      expect(trimmed('aaaaaaaaaaaa@-.b!', type, 12)).toEqual(['@-.b!']);
    });
  }

  it('rule 5: a custom term remainder is covered in full', () => {
    expect(trimmed('aaaaaaaaaaaa@-.b!', 'ORG', 12, 'custom-term')).toEqual(['@-.b!']);
  });

  it('rule 2: a whitelisted winner keeps its span inside a larger match', () => {
    const secret = m('SECRET', 0, 20, 0.6);
    const ip = m('IPV4', 5, 10, 0.9);
    const out = resolveOverlaps([secret, ip], new Set([ip.value]));
    expect(spans(out)).toEqual([
      ['SECRET', 0, 5, OVERLAP_REMAINDER],
      ['IPV4', 5, 10, 'test'],
      ['SECRET', 10, 20, OVERLAP_REMAINDER],
    ]);
  });

  it('rule 4: a dropped whitelisted match leaves no remainder', () => {
    const email = m('EMAIL', 0, 10, 0.9);
    const phone = m('PHONE', 5, 15, 0.5);
    expect(resolveOverlaps([email, phone], new Set([phone.value]))).toEqual([email]);
  });

  it('rule 3: a whitelisted match overlapping a custom term is dropped', () => {
    const url = m('URL', 0, 20, 0.8);
    const custom = m('CUSTOM', 5, 10, 1, 'custom-term');
    const out = resolveOverlaps([url, custom], new Set([url.value]));
    expect(out).toEqual([custom]);
  });
});
