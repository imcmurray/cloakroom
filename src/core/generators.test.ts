import { describe, expect, it } from 'vitest';
import { generateRealistic, isLikelyDecoy, widenDecoy } from './generators';

const SEEDS = Array.from({ length: 50 }, (_, i) => i);

describe('isLikelyDecoy for URL values', () => {
  it.each([
    'https://example.com/abcd',
    'https://example.com',
    'http://example.org/',
    'https://example.net/a/b?c=d#e',
    'https://acme.example.com/x',
    'https://a.b.example.org',
    'https://my_app.example.com/',
    'https://example.com:8080/x',
    'https://example.com?x=1',
    'https://example.com#top',
    'https://example.com.',
    'HTTPS://EXAMPLE.COM/x',
    'https://app.test',
    'https://app.test/path',
    'https://app.test:3000/',
  ])('recognizes %s', (value) => {
    expect(isLikelyDecoy('URL', value)).toBe(true);
  });

  it.each([
    'Http://Acme.Example.NET/x',
    'https://APP.TEST/x',
    'https://a.b.c.d.app.test?q=1',
    'https://example.com./x',
    'https://example.com.:443/x',
    'https://bücher.example.com/',
    'https://cafe\u0301.example.org/',
    'https://пример.test/',
    'https://my-app-2.example.net/',
    'https://example.com/@files.corp.io',
    'https://example.com?to=user@files.corp.io',
    'https://example.com#user@files.corp.io',
    'https://example.com/?next=https://files.corp.io/',
  ])('accepts the host of %s', (value) => {
    expect(isLikelyDecoy('URL', value)).toBe(true);
  });

  it.each([
    'https://files.corp.io/get?next=//example.com/&session=abc',
    'https://files.corp.io/x.example.com/y',
    'https://files.corp.io/#//example.org',
    'https://files.corp.io/?h=a.example.net',
    'https://files.corp.io/run.test',
    'https://files.corp.io/?f=run.test',
    'https://files.corp.io?h=//example.com',
    'https://files.corp.io#.example.com',
    'http://files.corp.io/http://example.com/',
  ])('ignores the path, query and fragment of %s', (value) => {
    expect(isLikelyDecoy('URL', value)).toBe(false);
  });

  it.each([
    'https://notexample.com/',
    'https://example.com.corp.io/',
    'https://example.community/',
    'https://apptest/',
    'https://test/',
    'https://app.testing/',
    'https://example.com../',
    'https://app.test../',
  ])('matches whole labels only: %s', (value) => {
    expect(isLikelyDecoy('URL', value)).toBe(false);
  });

  it.each([
    'https://user:pass@example.com/',
    'https://user@acme.example.com/',
    'https://user@app.test/',
    'https://example.com@files.corp.io/',
    'https://example.com:123@files.corp.io/',
    'https://example.com\\@files.corp.io/',
    'https://files.corp.io,acme.example.com/',
  ])('treats userinfo and punctuated hosts as sensitive: %s', (value) => {
    expect(isLikelyDecoy('URL', value)).toBe(false);
  });

  it.each([
    '',
    'https://',
    'https:///',
    'https:///example.com',
    'example.com/abcd',
    '//example.com/',
    'ftp://example.com/',
    ' https://example.com/',
    'https://[2001:db8::1]/',
    'https://192.0.2.1/',
    'https://files.corp.io\\.example.com/',
    'https://files.corp.io%2f.example.com/',
    'https://files.corp.io).example.com/',
    'https://files.corp.io .example.com/',
    'https://example.com:abc/',
  ])('returns false without a plain reserved host: %j', (value) => {
    expect(isLikelyDecoy('URL', value)).toBe(false);
  });
});

describe('isLikelyDecoy for HOSTNAME values', () => {
  it.each([
    'acme.example.net',
    'example.com',
    'example.org',
    'example.net',
    'www.acme.example.com',
    'ACME.Example.Com',
    'acme-3.example.com',
    'example.com.',
    'example.com:443',
    'db.test',
    'DB.TEST',
    'a.b.db.test.',
    'my_db.example.org',
    'bücher.example.com',
  ])('recognizes %s', (value) => {
    expect(isLikelyDecoy('HOSTNAME', value)).toBe(true);
  });

  it.each([
    '',
    'files.corp.io',
    'notexample.com',
    'example.com.corp.io',
    'test',
    'test.',
    'apptest',
    'example.com..',
    'files.corp.io/x.example.com',
    'files.corp.io//example.com',
    'example.com/',
    'https://example.com',
    'user@example.com',
    'files.corp.io,acme.example.com',
    'files.corp.io?.example.com',
    'files.corp.io#.example.com',
    'files.corp.io\\.example.com',
    'files.corp.io%.example.com',
    'files.corp.io).example.com',
    'files.corp.io .example.com',
    '192.0.2.1',
    '[2001:db8::1]',
    '2001:db8::1',
  ])('returns false for %j', (value) => {
    expect(isLikelyDecoy('HOSTNAME', value)).toBe(false);
  });
});

describe('isLikelyDecoy for issued values', () => {
  it.each([
    ['URL', 'https://files.corp.io/x'],
    ['HOSTNAME', 'files.corp.io'],
    ['HOSTNAME', 'www.corp.io'],
  ] as const)('recognizes generated %s decoys for %s', (type, original) => {
    for (const seed of SEEDS) {
      const decoy = generateRealistic(type, original, seed);
      const widened = widenDecoy(type, decoy, 3);
      expect(isLikelyDecoy(type, decoy), decoy).toBe(true);
      expect(widened).not.toBe(decoy);
      expect(isLikelyDecoy(type, widened), widened).toBe(true);
    }
  });

  it.each([
    ['URL', 'https://example.com/abcdefgh-3'],
    ['HOSTNAME', 'acme-3.example.com'],
  ] as const)('recognizes the widened %s form %s', (type, value) => {
    expect(isLikelyDecoy(type, value)).toBe(true);
  });
});

describe('isLikelyDecoy behaviour across calls', () => {
  it.each([
    ['URL', 'https://example.com/abcd', true],
    ['URL', 'https://files.corp.io/', false],
    ['HOSTNAME', 'acme.example.net', true],
    ['HOSTNAME', 'files.corp.io', false],
  ] as const)('gives the same result when %s %s is repeated', (type, value, expected) => {
    const results = Array.from({ length: 5 }, () => isLikelyDecoy(type, value));
    expect(results).toEqual(Array(5).fill(expected));
  });

  const labels = 'a.'.repeat(100_000);

  it.each([
    ['URL', 'reserved host', `https://${labels}example.com/`, true],
    ['URL', 'other host', `https://${labels}corp.io/`, false],
    ['URL', 'dots with an invalid end', `https://${'.'.repeat(100_000)}!`, false],
    ['URL', 'long port with an invalid end', `https://a:${'1'.repeat(100_000)}!`, false],
    ['HOSTNAME', 'reserved host', `${labels}example.com`, true],
    ['HOSTNAME', 'dots with an invalid end', `${'.'.repeat(100_000)}!`, false],
  ] as const)('handles a long %s value quickly (%s)', (type, _label, value, expected) => {
    const start = performance.now();
    const result = isLikelyDecoy(type, value);
    const elapsed = performance.now() - start;
    expect(result).toBe(expected);
    expect(elapsed).toBeLessThan(1000);
  });
});
