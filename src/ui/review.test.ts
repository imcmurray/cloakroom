import { describe, it, expect } from 'vitest';
import { engine } from '../core/engine';
import { segmentizeSanitized, decideSelectionAction, priorForResanitize, keepPresent } from './review';
import type { MappingEntry } from '../core/types';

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
