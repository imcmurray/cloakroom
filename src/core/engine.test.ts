import { describe, it, expect, vi, afterEach } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { engine } from './engine';
import { generateRealistic } from './generators';
import { encryptBridge, decryptBridge } from './crypto';

const SAMPLE = `
[2026-06-30 14:22:01] ERROR auth-service: login failed for ian.mcmurray@gmail.com
  from client 192.168.1.100 (also seen at 192.168.1.100 earlier)
  forwarded via gateway 10.20.30.40
  token=sk-live_AB12cd34EF56gh78IJ90kl12 aws=AKIAIOSFODNN7EXAMPLE
  user "Ian McMurray" employer "Moss Courthouse" ssn 521-22-1234 card 4111 1111 1111 1111
  trace 550e8400-e29b-41d4-a716-446655440000 at /home/ianm/secrets/key.pem
`;

describe('CloakroomEngine', () => {
  it('removes all sensitive originals from sanitized output', () => {
    const r = engine.sanitize(SAMPLE, {
      customTerms: [
        { value: 'Ian McMurray', type: 'PERSON' },
        { value: 'Moss Courthouse', type: 'ORG' },
      ],
    });
    for (const leak of [
      'ian.mcmurray@gmail.com',
      '192.168.1.100',
      '10.20.30.40',
      'sk-live_AB12cd34EF56gh78IJ90kl12',
      'AKIAIOSFODNN7EXAMPLE',
      'Ian McMurray',
      'Moss Courthouse',
      '521-22-1234',
      '4111 1111 1111 1111',
      '550e8400-e29b-41d4-a716-446655440000',
    ]) {
      expect(r.sanitized, `leaked: ${leak}`).not.toContain(leak);
    }
  });

  it('maps a repeated value to one consistent placeholder', () => {
    const r = engine.sanitize(SAMPLE);
    const ip = r.mapping.find((m) => m.original === '192.168.1.100');
    expect(ip?.count).toBe(2);
    const occurrences = r.sanitized.split(ip!.placeholder).length - 1;
    expect(occurrences).toBe(2);
  });

  it('round-trips: desanitize restores the original text exactly', () => {
    const r = engine.sanitize(SAMPLE, {
      customTerms: [
        { value: 'Ian McMurray', type: 'PERSON' },
        { value: 'Moss Courthouse', type: 'ORG' },
      ],
    });
    // Simulate an AI that echoes the sanitized text verbatim.
    const restored = engine.desanitize(r.sanitized, r.mapping);
    expect(restored).toBe(SAMPLE);
  });

  it('desanitizeSegments joins back to the same string and flags restored spans', () => {
    const r = engine.sanitize(SAMPLE, {
      customTerms: [{ value: 'Jane Doe', type: 'PERSON' }],
    });
    const segs = engine.desanitizeSegments(r.sanitized, r.mapping);
    // joining segments equals the plain desanitize output
    expect(segs.map((s) => s.text).join('')).toBe(engine.desanitize(r.sanitized, r.mapping));
    // every restored span's text is an original from the mapping
    const originals = new Set(r.mapping.map((m) => m.original));
    for (const s of segs.filter((x) => x.restored)) expect(originals.has(s.text)).toBe(true);
    // at least one restored span exists
    expect(segs.some((s) => s.restored)).toBe(true);
  });

  it('token mode produces opaque sentinels and still round-trips', () => {
    const r = engine.sanitize(SAMPLE, { mode: 'token' });
    expect(r.sanitized).toMatch(/«IPV4_\d+»/);
    expect(engine.desanitize(r.sanitized, r.mapping)).toBe(SAMPLE);
  });

  it('detects and decoys federal case numbers and captions', () => {
    const src = 'matter "Smith v. Jones" case 2:23-cv-00456-DBB; bankruptcy In re Doe 23-12345';
    const r = engine.sanitize(src);
    expect(r.sanitized).not.toContain('2:23-cv-00456-DBB');
    expect(r.sanitized).not.toContain('Smith v. Jones');
    expect(r.mapping.some((m) => m.type === 'CASE_NUMBER')).toBe(true);
    expect(r.mapping.some((m) => m.type === 'CASE_NAME')).toBe(true);
    // case-number decoy keeps the cv/structure but changes the digits
    const cn = r.mapping.find((m) => m.type === 'CASE_NUMBER' && m.original === '2:23-cv-00456-DBB')!;
    expect(cn.placeholder).toMatch(/^\d:\d{2}-cv-\d{5}-[A-Z]{3}$/);
    expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
  });

  it('decoys bare websites and phone numbers without touching email domains', () => {
    const src = 'call (801) 555-0142 or visit www.northwind-trading.com and ecf.utd.uscourts.gov; mail a@example-corp.com';
    const r = engine.sanitize(src);
    expect(r.sanitized).not.toContain('www.northwind-trading.com');
    expect(r.sanitized).not.toContain('ecf.utd.uscourts.gov');
    expect(r.mapping.some((m) => m.type === 'HOSTNAME')).toBe(true);
    expect(r.mapping.some((m) => m.type === 'PHONE')).toBe(true);
    // the email is handled as EMAIL (one mapping), not double-counted as a hostname
    expect(r.mapping.filter((m) => m.original === 'example-corp.com')).toHaveLength(0);
    expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
  });

  it('does not mistake clock timestamps for IPv6, but still catches real IPv6', () => {
    const r = engine.sanitize('[2026-06-30 14:22:01] peer fe80::1ff:fe23:4567:890a connected');
    // the timestamp survives untouched
    expect(r.sanitized).toContain('14:22:01');
    expect(r.mapping.some((m) => m.original === '14:22:01')).toBe(false);
    // a genuine IPv6 address is detected and redacted IN FULL (no partial `fe80::` leak)
    expect(r.sanitized).not.toContain('fe80');
    const ip6 = r.mapping.find((m) => m.type === 'IPV6');
    expect(ip6?.original).toBe('fe80::1ff:fe23:4567:890a');
  });

  it('respects the whitelist', () => {
    const r = engine.sanitize('connect to 127.0.0.1 and 8.8.8.8', { whitelist: ['127.0.0.1'] });
    expect(r.sanitized).toContain('127.0.0.1');
    expect(r.sanitized).not.toContain('8.8.8.8');
  });

  it('whitelisting protects the whole span from lower-confidence overlapping detectors', () => {
    // The digit run inside a UUID is PHONE-shaped; before the fix, whitelisting
    // the UUID removed it pre-overlap-resolution and PHONE claimed its digits.
    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    const r = engine.sanitize(`trace ${uuid} end`, { whitelist: [uuid] });
    expect(r.sanitized).toContain(uuid);
    expect(r.mapping).toHaveLength(0);
  });

  it('generates Luhn-valid fake credit cards from the test BIN', () => {
    const r = engine.sanitize('card 4111 1111 1111 1111');
    const fake = r.mapping.find((m) => m.type === 'CREDIT_CARD')!.placeholder.replace(/\D/g, '');
    expect(fake[0]).toBe('4');
    // Luhn check
    let sum = 0, dbl = false;
    for (let i = fake.length - 1; i >= 0; i--) {
      let d = +fake[i];
      if (dbl) { d *= 2; if (d > 9) d -= 9; }
      sum += d; dbl = !dbl;
    }
    expect(sum % 10).toBe(0);
  });

  it('does not swallow a trailing space/word after a spaced card number', () => {
    const r = engine.sanitize('card 4111 1111 1111 1111 declined at checkout');
    const card = r.mapping.find((m) => m.type === 'CREDIT_CARD')!;
    // the match must be exactly the card digits/spacing — no trailing separator
    expect(card.original).toBe('4111 1111 1111 1111');
    // so the decoy stays a separate word and never mashes into "declined"
    expect(r.sanitized).toContain(' declined at checkout');
    expect(r.sanitized).not.toMatch(/\ddeclined/i);
    expect(engine.desanitize(r.sanitized, r.mapping)).toBe('card 4111 1111 1111 1111 declined at checkout');
  });

  it('priorMapping keeps a repeated value consistent across separate calls', () => {
    const first = engine.sanitize('login from 10.1.2.3 by bob@corp.com');
    const ipDecoy = first.mapping.find((m) => m.original === '10.1.2.3')!.placeholder;
    // Second, independent call that shares the IP — seed it with the first mapping.
    const second = engine.sanitize('retry from 10.1.2.3 timed out', { priorMapping: first.mapping });
    // same real IP → same decoy as before
    expect(second.sanitized).toContain(ipDecoy);
    // and the merged mapping still has exactly one entry for that IP
    expect(second.mapping.filter((m) => m.original === '10.1.2.3')).toHaveLength(1);
    // the carried-through email (not in the 2nd text) is retained for restore
    expect(second.mapping.some((m) => m.original === 'bob@corp.com')).toBe(true);
  });

  it('encrypts and decrypts a bridge file with the right passphrase', async () => {
    const r = engine.sanitize(SAMPLE);
    const blob = await encryptBridge(r.mapping, 'correct horse battery staple');
    const back = await decryptBridge(blob, 'correct horse battery staple');
    expect(back.mapping).toEqual(r.mapping);
    await expect(decryptBridge(blob, 'wrong passphrase')).rejects.toThrow();
  });
});

describe('reserved placeholders', () => {
  const TEXT = 'from 10.1.2.3';
  const token = { mode: 'token' } as const;

  it('numbers a new token past a reserved one and leaves the reserved one out of the result', () => {
    const r = engine.sanitize(TEXT, { ...token, reservedPlaceholders: ['«IPV4_3»'] });
    expect(r.sanitized).toBe('from «IPV4_4»');
    expect(r.mapping.map((m) => m.placeholder)).toEqual(['«IPV4_4»']);
    expect(r.audit.map((a) => a.placeholder)).toEqual(['«IPV4_4»']);
  });

  it('numbers from 1 when nothing is reserved', () => {
    expect(engine.sanitize(TEXT, token).sanitized).toBe('from «IPV4_1»');
    expect(engine.sanitize(TEXT, { ...token, reservedPlaceholders: [] }).sanitized).toBe('from «IPV4_1»');
  });

  it('reads the type of tokens with digits or underscores, and takes the highest number', () => {
    const r = engine.sanitize('host 2001:db8:1:2:3:4:5:6 card 4111 1111 1111 1111 ip 10.1.2.3', {
      ...token,
      reservedPlaceholders: ['«IPV6_7»', '«CREDIT_CARD_4»', '«IPV4_9»', '«IPV4_2»'],
    });
    expect(r.mapping.map((m) => m.placeholder).sort()).toEqual(['«CREDIT_CARD_5»', '«IPV4_10»', '«IPV6_8»']);
  });

  it('steps past reserved tokens whose type is not upper case', () => {
    const r = engine.sanitize('at Acme.', {
      ...token,
      customTerms: [{ value: 'Acme', type: 'org' as 'ORG' }],
      reservedPlaceholders: ['«org_1»', '«org_2»'],
    });
    expect(r.sanitized).toBe('at «org_3».');
  });

  it('does not give a reserved decoy to a value', () => {
    const decoy = engine.sanitize(TEXT, { seed: 1 }).mapping[0].placeholder;
    const r = engine.sanitize(TEXT, { seed: 1, reservedPlaceholders: [decoy] });
    expect(r.mapping).toHaveLength(1);
    expect(r.mapping[0].placeholder).not.toBe(decoy);
    expect(r.sanitized).not.toBe(`from ${decoy}`);
  });

  it('lets the priorMapping value keep a placeholder that is also reserved, and no other value', () => {
    for (const mode of ['token', 'realistic'] as const) {
      const first = engine.sanitize(TEXT, { mode, seed: 1 });
      const ph = first.mapping[0].placeholder;
      const r = engine.sanitize('from 10.9.9.9 and 10.1.2.3', {
        mode,
        seed: 1,
        priorMapping: first.mapping,
        reservedPlaceholders: [ph],
      });
      expect(r.mapping.find((m) => m.original === '10.1.2.3')!.placeholder).toBe(ph);
      expect(r.mapping.find((m) => m.original === '10.9.9.9')!.placeholder).not.toBe(ph);
    }
  });
});

describe('random decoys', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('decoys vary between calls without a seed', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const v = generateRealistic('SSN', '521-22-1234');
      expect(v).toMatch(/^9\d{2}-\d{2}-\d{4}$/);
      seen.add(v);
    }
    expect(seen.size).toBeGreaterThan(1);
  });

  it('separate sanitize calls give different SSN placeholders without a seed', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const r = engine.sanitize('ssn 521-22-1234');
      const m = r.mapping.find((e) => e.original === '521-22-1234');
      expect(m).toBeDefined();
      seen.add(m!.placeholder);
    }
    expect(seen.size).toBeGreaterThan(1);
  });

  it('a decoy cannot be regenerated from its original', () => {
    const candidates: string[] = ['521-22-1234'];
    for (let i = 0; i < 120; i++) {
      const a = String(100 + ((i * 37) % 800));
      const b = String(10 + ((i * 13) % 80));
      const c = String(1000 + ((i * 71) % 8000));
      candidates.push(`${a}-${b}-${c}`);
    }
    expect(candidates.length).toBeGreaterThanOrEqual(100);
    let matches = 0;
    for (let i = 0; i < 20; i++) {
      const r = engine.sanitize('ssn 521-22-1234');
      const decoy = r.mapping.find((e) => e.original === '521-22-1234')!.placeholder;
      let hit = false;
      for (const c of candidates) {
        for (const s of [0, 1, 2]) {
          if (generateRealistic('SSN', c, s) === decoy && c === '521-22-1234') hit = true;
        }
      }
      if (hit) matches++;
    }
    expect(matches).toBeLessThanOrEqual(1);
  });

  it('a repeated value gets one placeholder within a call', () => {
    const r = engine.sanitize('from 10.1.2.3 then 10.1.2.3 again');
    const entries = r.mapping.filter((m) => m.type === 'IPV4');
    expect(entries).toHaveLength(1);
    expect(entries[0].count).toBe(2);
    expect(r.sanitized.split(entries[0].placeholder)).toHaveLength(3);
  });

  it('priorMapping carries a decoy across calls without a seed', () => {
    for (let i = 0; i < 10; i++) {
      const first = engine.sanitize('host 10.1.2.3 up');
      const ph = first.mapping.find((m) => m.original === '10.1.2.3')!.placeholder;
      const second = engine.sanitize('again 10.1.2.3 and 10.9.9.9', { priorMapping: first.mapping });
      expect(second.sanitized).toContain(ph);
      expect(second.mapping.filter((m) => m.original === '10.1.2.3')).toHaveLength(1);
    }
  });

  it('a given seed makes output repeatable, including seed 0', () => {
    for (const seed of [7, 0]) {
      const a = engine.sanitize(SAMPLE, { seed });
      const b = engine.sanitize(SAMPLE, { seed });
      expect(b.sanitized).toEqual(a.sanitized);
      expect(b.mapping).toEqual(a.mapping);
    }
  });

  it('round-trips the sample without a seed', () => {
    const r = engine.sanitize(SAMPLE);
    expect(engine.desanitize(r.sanitized, r.mapping)).toBe(SAMPLE);
  });

  it('throws without crypto.getRandomValues unless token mode or a seed is used', () => {
    vi.stubGlobal('crypto', undefined);
    expect(() => engine.sanitize('ssn 521-22-1234')).toThrow(/crypto\.getRandomValues/);
    expect(() => engine.sanitize('ssn 521-22-1234', { mode: 'token' })).not.toThrow();
    expect(() => engine.sanitize('ssn 521-22-1234', { seed: 1 })).not.toThrow();
  });

  it('core sources import no Node APIs', () => {
    const dir = dirname(fileURLToPath(import.meta.url));
    for (const f of readdirSync(dir)) {
      if (!f.endsWith('.ts') || f.endsWith('.test.ts')) continue;
      const src = readFileSync(join(dir, f), 'utf8');
      expect(src, f).not.toContain("from 'node:");
      expect(src, f).not.toContain('require(');
    }
  });
});
