import { describe, it, expect } from 'vitest';
import { engine } from '../core/engine';
import {
  segmentizeSanitized, decideSelectionAction, priorForResanitize, keepPresent,
  recordIssued, resanitizeOptions, presentGaps, type IssuedEntry,
} from './review';
import type { CustomTerm, EntityType, MappingEntry, SanitizeResult } from '../core/types';

const SRC = 'login for admin@corp.com from 10.1.2.3; note ProjectX unchanged';

describe('segmentizeSanitized', () => {
  it('splits sanitized text into decoy and untouched segments that rejoin exactly', () => {
    const r = engine.sanitize(SRC);
    const segs = segmentizeSanitized(r.sanitized, r.mapping);
    expect(segs.map((s) => s.text).join('')).toBe(r.sanitized);
    // both decoys present as entry-bearing segments
    const decoys = segs.filter((s) => s.entry).map((s) => s.entry!.type).sort();
    expect(decoys).toEqual(['EMAIL', 'IPV4']);
    // untouched text (the missed term) carries no entry — that's the review signal
    expect(segs.some((s) => !s.entry && s.text.includes('ProjectX'))).toBe(true);
  });

  it('handles empty mapping and empty text', () => {
    expect(segmentizeSanitized('abc', [])).toEqual([{ text: 'abc' }]);
    expect(segmentizeSanitized('', [])).toEqual([{ text: '' }]);
  });
});

describe('decideSelectionAction', () => {
  const r = engine.sanitize(SRC);
  const ipDecoy = r.mapping.find((m) => m.type === 'IPV4')!;

  it('plain leftover text → cloak', () => {
    expect(decideSelectionAction('  ProjectX ', r.mapping)).toEqual({ kind: 'cloak', value: 'ProjectX' });
  });

  it('an exact decoy → uncloak, and the exact original too', () => {
    expect(decideSelectionAction(ipDecoy.placeholder, r.mapping)).toEqual({ kind: 'uncloak', entry: ipDecoy });
    expect(decideSelectionAction('10.1.2.3', r.mapping)).toEqual({ kind: 'uncloak', entry: ipDecoy });
  });

  it('blocks multi-line, pipe, decoy-crossing, and empty selections with reasons', () => {
    expect(decideSelectionAction('a\nb', r.mapping).kind).toBe('blocked');
    expect(decideSelectionAction('a | b', r.mapping).kind).toBe('blocked');
    expect(decideSelectionAction(`from ${ipDecoy.placeholder};`, r.mapping).kind).toBe('blocked');
    expect(decideSelectionAction('   ', r.mapping).kind).toBe('blocked');
  });
});

describe('priorForResanitize', () => {
  const prev: MappingEntry[] = [
    { type: 'IPV4', original: '10.1.2.3', placeholder: '203.0.113.5', count: 3 },
    { type: 'EMAIL', original: 'a@b.com', placeholder: '«EMAIL_1»', count: 1 },
    { type: 'IPV4', original: '10.9.9.9', placeholder: '203.0.113.9', count: 2 },
  ];

  it('returns [] for undefined and token mode', () => {
    expect(priorForResanitize(undefined, 'realistic', [])).toEqual([]);
    expect(priorForResanitize(prev, 'token', [])).toEqual([]);
  });

  it('drops whitelisted originals and token placeholders, zeroing counts', () => {
    const out = priorForResanitize(prev, 'realistic', ['10.9.9.9']);
    expect(out).toEqual([{ type: 'IPV4', original: '10.1.2.3', placeholder: '203.0.113.5', count: 0 }]);
  });

  it('does not mutate its input', () => {
    const copy = JSON.parse(JSON.stringify(prev));
    priorForResanitize(prev, 'realistic', ['10.9.9.9']);
    expect(prev).toEqual(copy);
  });
});

describe('re-sanitize flow', () => {
  const resan = (text: string, prevMapping: MappingEntry[], wl: string[] = []) =>
    keepPresent(
      engine.sanitize(text, {
        whitelist: wl,
        priorMapping: priorForResanitize(prevMapping, 'realistic', wl),
      }),
    );

  it('keeps existing decoys and counts reflect the new text', () => {
    const text = 'a 10.1.2.3 b 10.1.2.3 c bob@corp.com';
    const prev = engine.sanitize(text);
    for (const t of [text, text + ' d 10.7.7.7']) {
      const r = resan(t, prev.mapping);
      for (const m of prev.mapping) {
        const n = r.mapping.find((e) => e.original === m.original)!;
        expect(n.placeholder).toBe(m.placeholder);
        expect(n.count).toBe(t.split(m.original).length - 1);
      }
    }
  });

  it('removed values leave mapping and audit', () => {
    const prev = engine.sanitize('a 10.1.2.3 b bob@corp.com');
    const r = resan('a 10.1.2.3 b', prev.mapping);
    const gone = prev.mapping.find((m) => m.original === 'bob@corp.com')!;
    expect(r.mapping.some((m) => m.original === 'bob@corp.com')).toBe(false);
    expect(r.audit.some((a) => a.placeholder === gone.placeholder)).toBe(false);
    expect(r.mapping.some((m) => m.original === '10.1.2.3')).toBe(true);
  });

  it('whitelisted values stay verbatim and unmapped', () => {
    const text = 'a 10.1.2.3 b 10.9.9.9';
    const prev = engine.sanitize(text);
    const r = resan(text, prev.mapping, ['10.1.2.3']);
    expect(r.sanitized).toContain('10.1.2.3');
    expect(r.mapping.some((m) => m.original === '10.1.2.3')).toBe(false);
  });
});

type Mode = 'realistic' | 'token';

const TOKEN_SHAPE = /^«[A-Z0-9_]+_\d+»$/;
const OVERLAP_TERMS: CustomTerm[] = ['Moss Creek', 'Creek Road 12', 'Red Hill', 'Hill Lane 99'].map(
  (value) => ({ value, type: 'ORG' }),
);

/** One document tab, driven through the exported helpers. Seeded so runs repeat. */
function tab(customTerms: CustomTerm[] = [], seeded: IssuedEntry[] = []) {
  let issued = seeded;
  const runs: { text: string; mode: Mode; res: SanitizeResult }[] = [];
  return {
    get issued() {
      return issued;
    },
    runs,
    run(text: string, mode: Mode = 'realistic', wl: string[] = []): SanitizeResult {
      const res = keepPresent(
        engine.sanitize(text, { ...resanitizeOptions(issued, mode, wl), customTerms, seed: 1 }),
      );
      issued = recordIssued(issued, res.mapping, mode);
      runs.push({ text, mode, res });
      return res;
    },
  };
}

/** Over every run, a placeholder stands for one original only. */
function expectOneOriginalPerPlaceholder(t: ReturnType<typeof tab>, before: MappingEntry[] = []) {
  const seen = new Map(before.map((e) => [e.placeholder, e.original]));
  for (const { res } of t.runs) {
    for (const m of res.mapping) {
      expect(seen.get(m.placeholder) ?? m.original, m.placeholder).toBe(m.original);
      seen.set(m.placeholder, m.original);
    }
  }
}

/** Every run's output restores to that run's text with the final issued list. */
function expectAllRunsRestore(t: ReturnType<typeof tab>) {
  for (const { text, res } of t.runs) {
    expect(engine.desanitize(res.sanitized, t.issued)).toBe(text);
  }
}

const ph = (res: SanitizeResult, original: string) =>
  res.mapping.find((m) => m.original === original)!.placeholder;

describe('placeholders across re-sanitizing', () => {
  it('restores an earlier output with a later mapping when overlap remainders change', () => {
    const t = tab(OVERLAP_TERMS);
    const text1 = 'at Moss Creek Road 12.';
    const r1 = t.run(text1);
    const r2 = t.run('at Red Hill Lane 99, then Moss Creek Road 12.');
    const back = engine.desanitize(r1.sanitized, r2.mapping);
    expect(back).not.toContain('Red');
    expect(back).toBe(text1);

    const moss1 = r1.mapping.find((m) => m.original.startsWith('Moss'))!;
    const moss2 = r2.mapping.find((m) => m.original.startsWith('Moss'))!;
    const red = r2.mapping.find((m) => m.original.startsWith('Red'))!;
    expect(moss1.placeholder).toMatch(TOKEN_SHAPE);
    expect(moss2.placeholder).toBe(moss1.placeholder);
    expect(red.placeholder).not.toBe(moss1.placeholder);
    expectOneOriginalPerPlaceholder(t);
    expectAllRunsRestore(t);
  });

  it('keeps the token of a remaining value when an earlier one is removed', () => {
    const t = tab();
    const text1 = 'from 10.1.2.3 to 10.9.9.9';
    const r1 = t.run(text1, 'token');
    const r2 = t.run('to 10.9.9.9', 'token');
    expect(ph(r2, '10.9.9.9')).toBe(ph(r1, '10.9.9.9'));
    const partial = engine.desanitize(r1.sanitized, r2.mapping);
    expect(partial).toBe(`from ${ph(r1, '10.1.2.3')} to 10.9.9.9`);
    expect(engine.desanitize(r1.sanitized, t.issued)).toBe(text1);
  });

  it('gives a new value a token never issued before', () => {
    const t = tab();
    t.run('ip 10.1.2.3 mail a@corp.com v6 2001:db8:1:2:3:4:5:6', 'token');
    const issuedBefore = new Set(t.issued.map((e) => e.placeholder));
    t.run('nothing here', 'token');
    const r = t.run('ip 10.7.7.7 mail b@corp.com', 'token');
    expect(r.mapping).toHaveLength(2);
    for (const m of r.mapping) expect(issuedBefore.has(m.placeholder), m.placeholder).toBe(false);
    expectAllRunsRestore(t);
  });

  it('gives no new value the decoy of a removed one, even with the decoy pool used up', () => {
    const names = ['Alpha', 'Bravo', 'Charlie', 'Delta', 'Echo', 'Foxtrot', 'Golf', 'India',
      'Juliett', 'Kilo', 'Lima', 'Mike', 'Oscar'].map((n) => `${n} Quarry`);
    const t = tab(names.map((value) => ({ value, type: 'ORG' })));
    const gone = ph(t.run(`x ${names[0]}.`), names[0]);
    t.run(`x ${names.slice(1, 4).join(', ')}.`);
    const last = t.run(`x ${names.slice(1).join(', ')}.`);
    expect(last.mapping).toHaveLength(12);
    expect(last.mapping.map((m) => m.placeholder)).not.toContain(gone);
    expectOneOriginalPerPlaceholder(t);
    expectAllRunsRestore(t);
  });

  it.each([
    ['realistic', 'token'],
    ['token', 'realistic'],
  ] as const)('keeps one original per placeholder switching %s → %s → back', (a, b) => {
    const t = tab(OVERLAP_TERMS);
    const text = 'at Moss Creek Road 12 from 10.1.2.3.';
    const r1 = t.run(text, a);
    const r2 = t.run(text, b);
    const r3 = t.run(text, a);
    expect(r3.mapping).toEqual(r1.mapping);
    expect(r3.sanitized).toBe(r1.sanitized);
    const tokenRun = a === 'token' ? r1 : r2;
    const realRun = a === 'token' ? r2 : r1;
    expect(ph(tokenRun, '10.1.2.3')).toMatch(TOKEN_SHAPE);
    expect(ph(realRun, '10.1.2.3')).not.toMatch(TOKEN_SHAPE);
    expectOneOriginalPerPlaceholder(t);
    expectAllRunsRestore(t);
  });

  it('drops removed values from mapping, audit and counts', () => {
    const t = tab();
    t.run('a 10.1.2.3 b bob@corp.com');
    const gone = ph(t.runs[0].res, 'bob@corp.com');
    const r = t.run('a 10.1.2.3 and 10.1.2.3');
    expect(r.mapping.map((m) => [m.original, m.count])).toEqual([['10.1.2.3', 2]]);
    expect(r.audit.map((a) => [a.placeholder, a.count])).toEqual([[r.mapping[0].placeholder, 2]]);
    expect(r.audit.some((a) => a.placeholder === gone)).toBe(false);
    for (const m of r.mapping) expect(m).not.toHaveProperty('mode');
  });

  it('keeps a whitelisted value verbatim and its earlier placeholder unused by others', () => {
    for (const mode of ['realistic', 'token'] as const) {
      const t = tab();
      const old = ph(t.run('ip 10.1.2.3', mode), '10.1.2.3');
      const r = t.run('ip 10.1.2.3 and 10.9.9.9', mode, ['10.1.2.3']);
      expect(r.sanitized).toContain('10.1.2.3');
      expect(r.mapping.map((m) => m.original)).toEqual(['10.9.9.9']);
      expect(ph(r, '10.9.9.9')).not.toBe(old);
      expect(engine.desanitize(old, t.issued)).toBe('10.1.2.3');
      t.run('ip 10.1.2.3', mode);
      expectOneOriginalPerPlaceholder(t);
      expectAllRunsRestore(t);
    }
  });

  it('still restores an earlier reply after every value was removed', () => {
    const t = tab();
    const r = t.run('ip 10.1.2.3');
    const empty = t.run('nothing here');
    expect(empty.mapping).toEqual([]);
    expect(engine.desanitize(r.sanitized, t.issued)).toBe('ip 10.1.2.3');
  });
});

describe('tokens of free-text term types', () => {
  // Term types come from user input, so they need not be upper case.
  const lower = 'org' as EntityType;
  const terms: CustomTerm[] = ['Acme', 'Beta'].map((value) => ({ value, type: lower }));

  it('does not give an issued lower-case token to another value', () => {
    const t = tab(terms);
    const r1 = t.run('at Acme.', 'token');
    expect(ph(r1, 'Acme')).toBe('«org_1»');
    const r2 = t.run('at Acme and Beta.', 'token', ['Acme']);
    expect(ph(r2, 'Beta')).not.toBe('«org_1»');
    expectOneOriginalPerPlaceholder(t);
    expectAllRunsRestore(t);
  });

  it('does not reuse a lower-case token from a list seeded without modes', () => {
    const bridge = engine.sanitize('at Acme.', { mode: 'token', customTerms: terms }).mapping;
    const t = tab(terms, recordIssued([], bridge));
    const r = t.run('at Beta.', 'token');
    expect(ph(r, 'Beta')).not.toBe(bridge[0].placeholder);
    expectOneOriginalPerPlaceholder(t, bridge);
    expectAllRunsRestore(t);
    expect(engine.desanitize(bridge[0].placeholder, t.issued)).toBe('Acme');
  });
});

describe('seeding from a mapping without modes', () => {
  const source = 'at Moss Creek Road 12 from 10.1.2.3.';
  const modes = ['realistic', 'token'] as const;
  const cases = modes.flatMap((from) => modes.map((next) => [from, next] as const));

  it.each(cases)('never reuses a %s placeholder for another value in a %s run', (from, next) => {
    const bridge = engine.sanitize(source, { mode: from, customTerms: OVERLAP_TERMS, seed: 1 }).mapping;
    const t = tab(OVERLAP_TERMS, recordIssued([], bridge));
    t.run('at Red Hill Lane 99 from 10.9.9.9.', next);
    t.run('at Red Hill Lane 99, Moss Creek Road 12 from 10.1.2.3 and 10.9.9.9.', next);
    expectOneOriginalPerPlaceholder(t, bridge);
    expectAllRunsRestore(t);
    for (const e of bridge) expect(engine.desanitize(e.placeholder, t.issued)).toBe(e.original);
  });
});

describe('recordIssued', () => {
  const issued: IssuedEntry[] = [{ type: 'IPV4', original: '10.1.2.3', placeholder: '«IPV4_1»', count: 0 }];
  const mapping: MappingEntry[] = [
    { type: 'IPV4', original: '10.1.2.3', placeholder: '«IPV4_1»', count: 2 },
    { type: 'IPV4', original: '10.9.9.9', placeholder: '«IPV4_2»', count: 3 },
  ];

  it('appends only unlisted placeholders, with zero counts and the given mode', () => {
    expect(recordIssued(issued, mapping, 'token')).toEqual([
      issued[0],
      { type: 'IPV4', original: '10.9.9.9', placeholder: '«IPV4_2»', count: 0, mode: 'token' },
    ]);
  });

  it('omits the mode key when no mode is given', () => {
    for (const e of recordIssued([], mapping)) expect(e).not.toHaveProperty('mode');
  });

  it('returns a new array and leaves its inputs alone', () => {
    const a = structuredClone(issued);
    const b = structuredClone(mapping);
    const out = recordIssued(issued, mapping, 'realistic');
    expect(out).not.toBe(issued);
    expect(issued).toEqual(a);
    expect(mapping).toEqual(b);
  });
});

describe('carrying issued placeholders', () => {
  const entry = (original: string, placeholder: string, mode?: Mode): IssuedEntry => ({
    type: 'IPV4', original, placeholder, count: 4, ...(mode ? { mode } : {}),
  });
  const issued: IssuedEntry[] = [
    entry('1', '«IPV4_1»', 'realistic'),
    entry('2', '192.0.2.2', 'realistic'),
    entry('3', '«IPV4_3»', 'token'),
    entry('4', '192.0.2.4'),
    entry('5', '«IPV4_5»'),
    entry('6', '«IPV6_1»'),
    entry('7', '192.0.2.7', 'realistic'),
  ];

  it('carries entries by the mode that issued them, without the mode key', () => {
    const copy = structuredClone(issued);
    const real = priorForResanitize(issued, 'realistic', ['7']);
    expect(real.map((e) => e.original)).toEqual(['1', '2', '4']);
    for (const e of real) expect(Object.keys(e).sort()).toEqual(['count', 'original', 'placeholder', 'type']);
    expect(real.every((e) => e.count === 0)).toBe(true);
    expect(priorForResanitize(issued, 'token', []).map((e) => e.original)).toEqual(['3']);
    expect(priorForResanitize([], 'token', [])).toEqual([]);
    expect(issued).toEqual(copy);
  });

  it('reserves every issued placeholder, whatever its mode or whitelist state', () => {
    const opts = resanitizeOptions(issued, 'token', ['7']);
    expect(opts.mode).toBe('token');
    expect(opts.whitelist).toEqual(['7']);
    expect(opts.priorMapping).toEqual(priorForResanitize(issued, 'token', ['7']));
    expect(opts.reservedPlaceholders).toEqual(issued.map((e) => e.placeholder));
  });
});

describe('restoring with the issued list', () => {
  it('reports only current values as missing from a reply', () => {
    const t = tab();
    t.run('a 10.1.2.3', 'token');
    const r = t.run('b 10.9.9.9 c bob@corp.com', 'token');
    const reply = `about ${ph(r, '10.9.9.9')}`;
    const gaps = presentGaps(engine.reverseGaps(reply, t.issued), r.mapping);
    expect(gaps.map((g) => g.original)).toEqual(['bob@corp.com']);
  });

  it('prefers a longer earlier placeholder over a current one inside it', () => {
    const issued: IssuedEntry[] = [
      { type: 'IPV4', original: '10.1.2.3', placeholder: '192.0.2.10', count: 0 },
      { type: 'IPV4', original: '10.9.9.9', placeholder: '192.0.2.1', count: 0 },
    ];
    expect(engine.desanitize('see 192.0.2.10', issued)).toBe('see 10.1.2.3');
  });
});
