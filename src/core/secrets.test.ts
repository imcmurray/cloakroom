import { describe, it, expect } from 'vitest';
import { engine } from './engine';
import { isLikelyDecoy } from './generators';

// Test secrets are assembled from pieces so this file never contains a
// literal that GitHub push protection (or Cloakroom's own scan) would flag.
const ANTHROPIC = 'sk-ant-' + 'api03-' + 'A1b2'.repeat(10);
const OPENAI = 'sk-proj-' + 'Q9w8'.repeat(8);
const STRIPE = 'sk_' + 'live_' + 'Z7y6'.repeat(6);
const GITHUB_PAT = 'github_' + 'pat_' + '11ABCDEFG0_' + 'x'.repeat(40);
const GITLAB_PAT = 'glpat-' + 'k9'.repeat(10);
const NPM = 'npm_' + 'N4m5'.repeat(9);
const GOOGLE = 'AIza' + 'Sy' + 'G7'.repeat(16) + 'h';
const AWS_SECRET = 'wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYEXAMPLEKEY';
const PEM =
  '-----BEGIN OPENSSH PRIVATE KEY-----\n' +
  'b3Bl'.repeat(16) +
  '\n' +
  'QUJD'.repeat(16) +
  '\n-----END OPENSSH PRIVATE KEY-----';

describe('secret detectors', () => {
  const cases: Array<[string, string, string]> = [
    ['Anthropic key', `ANTHROPIC_API_KEY ${ANTHROPIC}`, ANTHROPIC],
    ['OpenAI project key', `key ${OPENAI} end`, OPENAI],
    ['Stripe live key', `stripe ${STRIPE}`, STRIPE],
    ['GitHub fine-grained PAT', `gh ${GITHUB_PAT}`, GITHUB_PAT],
    ['GitLab PAT', `gl ${GITLAB_PAT}`, GITLAB_PAT],
    ['npm token', `//registry.npmjs.org/:_authToken ${NPM}`, NPM],
    ['Google API key', `maps ${GOOGLE}`, GOOGLE],
    ['AWS secret access key', `aws_secret_access_key = ${AWS_SECRET}`, AWS_SECRET],
    ['password= assignment', 'password=CorrectHorseBatteryStaple9', 'CorrectHorseBatteryStaple9'],
    ['env-style key', 'DB_PASSWORD: hunter2hunter2', 'hunter2hunter2'],
    ['JSON secret', '{"client_secret": "s3cr3t-v4lue-0042"}', 's3cr3t-v4lue-0042'],
    ['URI password', 'postgres://admin:Hunter2Secret@db.internal:5432/prod', 'Hunter2Secret'],
    ['PEM private key', `key:\n${PEM}\nend`, 'b3Bl'.repeat(16)],
  ];

  for (const [label, src, secret] of cases) {
    it(`detects and round-trips: ${label}`, () => {
      const r = engine.sanitize(src);
      expect(r.sanitized, `leaked: ${label}`).not.toContain(secret);
      expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
    });
  }

  it('replaces only the value of a key=value secret, keeping the key name', () => {
    const r = engine.sanitize('DB_PASSWORD=hunter2hunter2 next');
    expect(r.sanitized).toMatch(/^DB_PASSWORD=\S+ next$/);
    expect(r.mapping.find((m) => m.type === 'SECRET')?.original).toBe('hunter2hunter2');
  });

  it('keeps the PEM armor lines on the decoy', () => {
    const r = engine.sanitize(PEM);
    expect(r.sanitized.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----\n')).toBe(true);
    expect(r.sanitized.endsWith('\n-----END OPENSSH PRIVATE KEY-----')).toBe(true);
  });

  it('keeps the scheme and user of a connection string', () => {
    const r = engine.sanitize('postgres://admin:Hunter2Secret@db.internal:5432/prod');
    expect(r.sanitized.startsWith('postgres://admin:')).toBe(true);
  });
});

const roundTrip = (src: string) => {
  const r = engine.sanitize(src);
  expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
  return r;
};

describe('Slack tokens', () => {
  const body = ['123456789012', '1234567890123', 'aB3dE6gH9jK2mN5pQ8sT1vW4'].join('-');

  for (const p of ['b', 'a', 'p', 'r', 's']) {
    it(`AC1: redacts a whole xox${p} token`, () => {
      const token = 'xox' + p + '-' + body;
      const r = roundTrip(`the bot uses ${token} to post`);
      expect(r.mapping).toHaveLength(1);
      expect(r.mapping[0].type).toBe('API_KEY');
      expect(r.mapping[0].original).toBe(token);
      expect(r.sanitized).not.toContain(token);
      expect(r.sanitized).not.toContain('aB3dE6gH9jK2mN5pQ8sT1vW4');
    });
  }

  it('AC2: a long first segment leaves no tail behind', () => {
    const token = 'xoxb-' + 'AbCd'.repeat(5) + '-' + '1234567890' + '-' + 'zZ9y'.repeat(3);
    const r = roundTrip(`token ${token} here`);
    expect(r.mapping).toHaveLength(1);
    expect(r.mapping[0].original).toBe(token);
    expect(r.sanitized).not.toContain('zZ9y');
  });

  for (const tail of ['test', 'your-token-here', 'your-slack-bot-token-goes-here']) {
    it(`AC3: leaves the placeholder xoxb-${tail} alone`, () => {
      const src = `set it to ${'xoxb-' + tail} first`;
      const r = engine.sanitize(src);
      expect(r.sanitized).toBe(src);
      expect(r.mapping).toHaveLength(0);
    });
  }

  it('rule 1: enforces the length and digit minimums at the boundary', () => {
    const min = 'xoxb-' + '12345678' + '-' + 'a'.repeat(11); // 25 chars, 8 digits
    expect(roundTrip(`t ${min} t`).mapping.map((m) => m.original)).toEqual([min]);
    for (const src of [min.slice(0, -1), 'xoxb-' + '1234567' + '-' + 'a'.repeat(12)]) {
      expect(engine.sanitize(`t ${src} t`).mapping).toHaveLength(0);
    }
  });

  it('rule 4: the decoy keeps length and hyphen positions', () => {
    const token = 'xoxb-' + body;
    const decoy = roundTrip(token).mapping[0].placeholder;
    expect(decoy).not.toBe(token);
    expect(decoy).toHaveLength(token.length);
    expect(decoy.replace(/[^-]/g, '.')).toBe(token.replace(/[^-]/g, '.'));
  });
});

describe('AWS access key IDs', () => {
  for (const prefix of ['ASIA', 'AKIA']) {
    it(`AC4/AC5: ${prefix} keys round-trip with a ${prefix} decoy`, () => {
      const key = prefix + 'Q7XM2'.repeat(3) + 'Z';
      const r = roundTrip(`aws id ${key} ok`);
      expect(r.mapping).toHaveLength(1);
      expect(r.mapping[0].type).toBe('AWS_KEY');
      expect(r.mapping[0].original).toBe(key);
      expect(r.sanitized).not.toContain(key);
      expect(r.mapping[0].placeholder).toMatch(new RegExp(`^${prefix}[0-9A-Z]{16}$`));
    });
  }

  it('rule 5: a custom AWS_KEY term with another prefix gets an AKIA decoy', () => {
    const value = 'my-internal-key-id';
    const r = engine.sanitize(`id ${value}`, { customTerms: [{ value, type: 'AWS_KEY' }] });
    expect(r.mapping[0].placeholder).toMatch(/^AKIA[0-9A-Z]{16}$/);
  });
});

describe('private keys', () => {
  const BEGIN = '-----BEGIN RSA ' + 'PRIVATE KEY-----';
  const END = '-----END RSA ' + 'PRIVATE KEY-----';
  const L1 = 'MIIEow+/Ab3d'.repeat(5) + 'QrSt'; // 64 chars
  const L2 = 'Zx9Yw8Vu/7+a'.repeat(5) + 'LmNo';
  const KEY = `${BEGIN}\n${L1}\n${L2}`;
  const keysOf = (r: ReturnType<typeof roundTrip>) => r.mapping.filter((m) => m.type === 'PRIVATE_KEY');

  it('AC6: a truncated key at end of text is one entry with the same shape', () => {
    const r = roundTrip(KEY);
    expect(r.mapping).toHaveLength(1);
    expect(r.mapping[0].type).toBe('PRIVATE_KEY');
    expect(r.mapping[0].original).toBe(KEY);
    expect(r.sanitized).not.toContain(L1);
    expect(r.sanitized).not.toContain(L2);
    expect(r.sanitized.startsWith(BEGIN + '\n')).toBe(true);
    expect(r.sanitized.split('\n').map((l) => l.length)).toEqual(KEY.split('\n').map((l) => l.length));
  });

  const followers: Array<[string, string]> = [
    ['end', '\nend'],
    ['Done', '\nDone reading file.\nnext line'],
    ['blank line and prose', '\n\nThe rest was cut off.'],
    ['path', '\n/bin/foo'], // a root unix-path ignores, so only the key is redacted
    ['CERTIFICATE END', '\n-----END ' + 'CERTIFICATE-----'],
    ['cut-off END', '\n-----END RSA PRIV'],
    ['trailing spaces and newline', '  \n'],
  ];
  for (const [label, tail] of followers) {
    it(`AC7/rules 9, 14: stops before following text (${label})`, () => {
      const r = roundTrip(KEY + tail);
      expect(r.mapping).toHaveLength(1);
      expect(r.mapping[0].original).toBe(KEY);
      expect(r.sanitized.endsWith(tail)).toBe(true);
      expect(r.sanitized).not.toContain(L2);
    });
  }

  it('rule 13: /usr/bin/foo stays outside the key, though unix-path redacts it', () => {
    const r = roundTrip(`${KEY}\n/usr/bin/foo`);
    expect(keysOf(r).map((m) => m.original)).toEqual([KEY]);
  });

  it('AC8: redacts a short last line', () => {
    const r = roundTrip(`${KEY}\nAb3dEf9h\nmore words here`);
    expect(r.mapping[0].original).toBe(`${KEY}\nAb3dEf9h`);
    expect(r.sanitized).not.toContain('Ab3dEf9h');
  });

  it('rule 11: redacts a padded last line', () => {
    const r = roundTrip(`${KEY}\nAb3dEf==`);
    expect(r.mapping[0].original).toBe(`${KEY}\nAb3dEf==`);
    expect(r.sanitized.endsWith('==')).toBe(true);
  });

  it('AC9: handles CRLF line breaks', () => {
    const src = `${BEGIN}\r\n${L1}\r\n${L2}\r\nend`;
    const r = roundTrip(src);
    expect(keysOf(r)).toHaveLength(1);
    expect(r.sanitized).not.toContain(L1);
    expect(r.sanitized).not.toContain(L2);
    expect(r.sanitized.endsWith('\r\nend')).toBe(true);
    expect(r.sanitized.split('\r\n').map((l) => l.length)).toEqual(src.split('\r\n').map((l) => l.length));
  });

  it('AC9: handles indented lines', () => {
    const src = `key: |\n    ${BEGIN}\n    ${L1}\n    ${L2}\nnext: 1`;
    const r = roundTrip(src);
    expect(keysOf(r)).toHaveLength(1);
    expect(r.sanitized).not.toContain(L1);
    expect(r.sanitized).not.toContain(L2);
    expect(r.sanitized).toMatch(new RegExp(`\\n    ${BEGIN}\\n    \\S{64}\\n    \\S{64}\\nnext: 1$`));
  });

  it('rule 10: allows text before the header and spaces after it', () => {
    const r = roundTrip(`saw ${BEGIN} \t\n${L1}`);
    expect(keysOf(r)).toHaveLength(1);
    expect(r.sanitized).not.toContain(L1);
  });

  for (const tail of ['', '\n', '\n\n', '\ngoes here in the file', '\n\n' + 'MIIEowIBAAKCAQEA1234']) {
    it(`AC10: a BEGIN with no body is unchanged (${JSON.stringify(tail)})`, () => {
      const r = engine.sanitize(BEGIN + tail);
      expect(r.sanitized).toBe(BEGIN + tail);
      expect(r.mapping).toHaveLength(0);
    });
  }

  it('rule 12: needs 16 characters and an uppercase letter on the first line', () => {
    for (const first of ['Ab3dEf9hAb3dEf9', 'abcd1234'.repeat(4)]) {
      const src = `${BEGIN}\n${first}`;
      expect(engine.sanitize(src).mapping.filter((m) => m.type === 'PRIVATE_KEY'), first).toHaveLength(0);
    }
    expect(keysOf(roundTrip(`${BEGIN}\nAb3dEf9hAb3dEf9h`))).toHaveLength(1);
  });

  it('AC11: two truncated keys give two entries', () => {
    const second = `${BEGIN}\n${'Kj4Hg5Fd'.repeat(8)}`;
    const r = roundTrip(`${KEY}\nand then the other one:\n${second}`);
    expect(keysOf(r).map((m) => m.original).sort()).toEqual([KEY, second].sort());
    expect(r.sanitized).toContain('\nand then the other one:\n');
  });

  it('rule 15: two adjacent truncated keys are separate matches', () => {
    const second = `${BEGIN}\n${'Kj4Hg5Fd'.repeat(8)}`;
    const r = roundTrip(`${KEY}\n${second}`);
    expect(keysOf(r).map((m) => m.original).sort()).toEqual([KEY, second].sort());
  });

  it('AC12: a complete block then a truncated key give two entries', () => {
    const second = `${BEGIN}\n${'Kj4Hg5Fd'.repeat(8)}`;
    const r = roundTrip(`${PEM}\nsome prose\n${second}`);
    expect(keysOf(r).map((m) => m.original).sort()).toEqual([PEM, second].sort());
    expect(r.sanitized).toContain('\nsome prose\n');
  });

  it('AC13: a complete block is one entry with both armor lines on the decoy', () => {
    const r = roundTrip(PEM);
    expect(r.mapping).toHaveLength(1);
    expect(r.mapping[0].original).toBe(PEM);
    expect(r.mapping[0].placeholder.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----\n')).toBe(true);
    expect(r.mapping[0].placeholder.endsWith('\n-----END OPENSSH PRIVATE KEY-----')).toBe(true);
  });

  it('rules 6, 7: spans from the first BEGIN to the first END, whatever lies between', () => {
    const block = `${BEGIN}\n${L1}\nsome notes\n\n${BEGIN}\n${L2}\n${END}`;
    const r = roundTrip(`a ${block} b ${END}`);
    expect(keysOf(r).map((m) => m.original)).toEqual([block]);
  });

  it('rule 6: matches a single-line block and resumes after its END', () => {
    const one = `${BEGIN}${'QUJD'.repeat(5)}${END}`;
    const two = `${BEGIN} ${'REVG'.repeat(5)} ${END}`;
    const r = roundTrip(`${one} and ${two}`);
    expect(keysOf(r).map((m) => m.original).sort()).toEqual([one, two].sort());
  });

  it('rule 18: repeated and interleaved calls give the same results', () => {
    const originals = (src: string) => engine.sanitize(src).mapping.map((m) => m.original);
    const first = originals(KEY);
    originals(`${PEM}\n${KEY}`);
    originals(BEGIN);
    expect(originals(KEY)).toEqual(first);
    expect(originals(PEM)).toEqual([PEM]);
  });

  it('rule 19: empty input has no matches', () => {
    expect(engine.sanitize('').mapping).toHaveLength(0);
  });

  const timed = (src: string) => {
    const t = Date.now();
    const r = engine.sanitize(src);
    expect(Date.now() - t).toBeLessThan(10000);
    return r;
  };

  it('AC14: 50k BEGIN lines with no body finish in time', () => {
    const src = `${BEGIN}\n`.repeat(50000);
    expect(timed(src).mapping).toHaveLength(0);
  }, 60000);

  it('AC14: 20k truncated keys finish in time', () => {
    const r = timed(`${BEGIN}\n${L1}\n`.repeat(20000));
    expect(r.sanitized).not.toContain(L1);
  }, 60000);
});

describe('secret assignments inside escaped JSON', () => {
  const PW = 'Winter2026!xyz';
  const MODES = ['realistic', 'token'] as const;
  const DEPTHS = [1, 2, 3];
  const SINGLE = String.raw`{"body":"{\"password\":\"Winter2026!xyz\"}"}`;

  const wrap = (s: string) => JSON.stringify({ body: s });
  const doc = (v: string, n: number) => {
    let s = JSON.stringify({ password: v });
    for (let i = 0; i < n; i++) s = wrap(s);
    return s;
  };
  const raw = (v: string, n: number) => {
    let s = v;
    for (let i = 0; i <= n; i++) s = JSON.stringify(s).slice(1, -1);
    return s;
  };
  const found = (src: string) => roundTrip(src).mapping.map((m) => [m.type, m.original]);
  const unchanged = (src: string, opts?: Parameters<typeof engine.sanitize>[1]) => {
    const r = engine.sanitize(src, opts);
    expect(r.sanitized, src).toBe(src);
    expect(r.mapping, src).toHaveLength(0);
  };

  it('replaces the value in a JSON string inside a JSON document', () => {
    const r = roundTrip(SINGLE);
    expect(r.sanitized).not.toContain(PW);
    expect(found(SINGLE)).toEqual([['SECRET', PW]]);
    expect(r.sanitized.startsWith(String.raw`{"body":"{\"password\":\"`)).toBe(true);
    expect(r.sanitized.endsWith(String.raw`\"}"}`)).toBe(true);
  });

  for (const n of DEPTHS) {
    for (const mode of MODES) {
      it(`replaces only the value at depth ${n} in ${mode} mode`, () => {
        const src = doc(PW, n);
        const r = engine.sanitize(src, { mode });
        expect(r.sanitized).not.toContain(PW);
        expect(r.mapping.map((m) => [m.type, m.original])).toEqual([['SECRET', PW]]);
        expect(r.sanitized).toBe(src.replace(PW, () => r.mapping[0].placeholder));
        expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
      });
    }
  }

  it('writes a token between the unchanged delimiters', () => {
    expect(engine.sanitize(SINGLE, { mode: 'token' }).sanitized).toBe(String.raw`{"body":"{\"password\":\"«SECRET_1»\"}"}`);
    const src = doc(PW, 2);
    expect(engine.sanitize(src, { mode: 'token' }).sanitized).toBe(src.replace(PW, '«SECRET_1»'));
  });

  it('has no depth limit', () => {
    expect(found(doc(PW, 8))).toEqual([['SECRET', PW]]);
  });

  const values: Array<[string, string]> = [
    ['a double quote', 'Moss"Zebra77'],
    ['a trailing backslash', 'Moss-Zebra77\\'],
    ['two trailing backslashes', 'Moss-Zebra77\\\\'],
    ['an inner backslash', 'Moss\\Zebra77'],
    ['a backslash before a quote', 'Moss\\"Zebra77'],
    ['a trailing quote', 'Moss-Zebra77"'],
    ['apostrophe, space, comma and braces', "Moss'Zebra 77, {x}"],
    ['backticks', 'Moss`Zebra`77'],
    ['a newline', 'Moss-Zebra\nQuartz'],
    ['a tab and a control character', 'Moss\tZebra\u0001Quartz'],
  ];
  for (const [label, v] of values) {
    it(`takes the whole raw value with ${label}`, () => {
      for (const n of DEPTHS) {
        for (const mode of MODES) {
          const src = doc(v, n);
          const r = engine.sanitize(src, { mode });
          expect(r.mapping.map((m) => [m.type, m.original]), `depth ${n} ${mode}`).toEqual([['SECRET', raw(v, n)]]);
          expect(r.sanitized).toBe(src.replace(raw(v, n), () => r.mapping[0].placeholder));
          expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
        }
      }
    });
  }

  it('reads each backslash run before a quote as closing, escaped or no match', () => {
    const bs = (count: number) => '\\'.repeat(count);
    for (const k of [1, 3, 7]) {
      const d = bs(k) + '"';
      for (let r = 0; r <= 4 * (k + 1); r++) {
        const src = `password=${d}abcdefgh${bs(r)}"ijklmnop${d} end`;
        const rem = r % (2 * (k + 1));
        const expected =
          rem === k ? [`abcdefgh${bs(r - k)}`] : rem === 2 * k + 1 ? [`abcdefgh${bs(r)}"ijklmnop`] : [];
        const got = roundTrip(src).mapping.map((m) => m.original);
        expect(got, `k=${k} r=${r}`).toEqual(expected);
      }
    }
  });

  const keys = [
    'pass', 'password', 'passwd', 'pwd', 'secret', 'token', 'api_key', 'api-key', 'apikey', 'access_key',
    'private_key', 'credential', 'credentials', 'client_secret', 'DB_PASSWORD', 'PassWord', 'TOKEN',
  ];
  for (const key of keys) {
    it(`accepts the key ${key}`, () => {
      const src = wrap(JSON.stringify({ [key]: PW }));
      expect(found(src)).toEqual([['SECRET', PW]]);
    });
  }

  it('allows whitespace around the separator and an unquoted key', () => {
    const sources = [
      String.raw`{"body":"{\"password\" : \"Winter2026!xyz\"}"}`,
      String.raw`{"body":"password  =  \"Winter2026!xyz\""}`,
      wrap(JSON.stringify({ password: PW }, null, 2)),
      String.raw`{"cmd":"export PASSWORD=\"Winter2026!xyz\""}`,
    ];
    for (const src of sources) expect(found(src), src).toEqual([['SECRET', PW]]);
  });

  it('keeps several assignments separate and the text between them unchanged', () => {
    const src = wrap(JSON.stringify({ user: 'bob', password: PW, client_secret: 'Moss-Zebra-77' }));
    const r = roundTrip(src);
    expect(r.mapping.map((m) => m.type)).toEqual(['SECRET', 'SECRET']);
    expect(r.mapping.map((m) => m.original).sort()).toEqual([PW, 'Moss-Zebra-77'].sort());
    expect(r.sanitized).toContain(String.raw`\"user\":\"bob\"`);
    expect(r.sanitized).toContain(String.raw`\"password\":\"`);
    expect(r.sanitized).toContain(String.raw`\"client_secret\":\"`);
    const t = engine.sanitize(src, { mode: 'token' });
    let expected = src;
    for (const m of t.mapping) expected = expected.replace(m.original, () => m.placeholder);
    expect(t.sanitized).toBe(expected);
  });

  it('matches unquoted values after an escaped key', () => {
    for (const n of DEPTHS) {
      let src = JSON.stringify({ token: 12345678 });
      for (let i = 0; i < n; i++) src = wrap(src);
      expect(found(src), `depth ${n}`).toEqual([['SECRET', '12345678']]);
    }
  });

  it('skips the listed words as unquoted values', () => {
    for (const word of ['null', 'true', 'false', 'undefined', 'boolean', 'unknown']) {
      for (const n of DEPTHS) {
        let src = `{"token":${word}}`;
        for (let i = 0; i < n; i++) src = wrap(src);
        unchanged(src);
      }
    }
  });

  it('counts the 6-character minimum in source characters', () => {
    expect(found(doc('abcdef', 1))).toEqual([['SECRET', 'abcdef']]);
    expect(found(doc('a"b', 1))).toEqual([['SECRET', raw('a"b', 1)]]);
  });

  it('leaves empty, short, variable, token and interrupted values alone', () => {
    for (const n of DEPTHS) {
      for (const v of ['', 'abcde', '${DB_PASS}', '«SECRET_1»', 'Moss«Zebra77', 'Moss»Zebra77']) unchanged(doc(v, n));
    }
    unchanged(wrap('{"token":null}'));
    unchanged(String.raw`"password=\"" + pw + "\""`);
    unchanged(String.raw`password=\"Winter2026!xyz" tail\"`);
  });

  it('needs a closing delimiter before a raw newline or the end of the text', () => {
    unchanged(String.raw`{\"password\":\"Winter2026!xyz`);
    unchanged(String.raw`{\"password\":\"Winter2026!xyz` + '\n' + String.raw`\"}`);
    unchanged(String.raw`password=\"Winter2026!xyz\\`);
  });

  it('does not run an empty or short value into the next field', () => {
    for (const n of DEPTHS) {
      for (const password of ['', 'abc']) {
        let src = JSON.stringify({ password, user: 'bob', note: 'nothing to hide here' });
        for (let i = 0; i < n; i++) src = wrap(src);
        unchanged(src);
      }
    }
  });

  it('honors the whitelist, enabledTypes and minConfidence', () => {
    unchanged(SINGLE, { whitelist: [PW] });
    unchanged(SINGLE, { enabledTypes: ['EMAIL'] });
    unchanged(SINGLE, { minConfidence: 0.9 });
    expect(engine.sanitize(SINGLE, { enabledTypes: ['SECRET'], minConfidence: 0.85 }).mapping).toHaveLength(1);
  });

  it('keeps the type EMAIL for an email filling the whole value', () => {
    const email = 'jane.doe@corp-mail.com';
    expect(found(doc(email, 1))).toEqual([['EMAIL', email]]);
  });

  it('reuses the placeholder from priorMapping', () => {
    const first = engine.sanitize(SINGLE);
    const next = String.raw`again: {\"token\":\"Winter2026!xyz\"}`;
    const second = engine.sanitize(next, { priorMapping: first.mapping });
    expect(second.sanitized).toBe(next.replace(PW, () => first.mapping[0].placeholder));
    expect(engine.desanitize(second.sanitized, second.mapping)).toBe(next);
  });

  it('gives the same results on repeated calls', () => {
    const run = () => engine.sanitize(SINGLE, { mode: 'token' });
    const first = run();
    engine.sanitize(doc('another-value-1234', 3));
    expect(run().sanitized).toBe(first.sanitized);
    expect(run().mapping).toEqual(first.mapping);
  });

  it('gives the expected matches for input without escaped quotes', () => {
    expect(found('{"client_secret": "s3cr3t-v4lue-0042"}')).toEqual([['SECRET', 's3cr3t-v4lue-0042']]);
    expect(found("password='Winter2026!xyz'")).toEqual([['SECRET', PW]]);
    expect(found('token: 12345678')).toEqual([['SECRET', '12345678']]);
    expect(found(String.raw`password=\Winter2026xyz`)).toEqual([['SECRET', String.raw`\Winter2026xyz`]]);
    for (const src of ['token: string', 'pass = prompt("x")', 'password=$DB_PASSWORD', 'token = process.env.TOKEN']) {
      unchanged(src);
    }
  });

  const timed = (src: string) => {
    const t = Date.now();
    const r = engine.sanitize(src);
    expect(Date.now() - t).toBeLessThan(10000);
    expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
    return r;
  };

  for (const [label, separator] of [['separate lines', '\n'], ['one line', ' ']]) {
    it(`sanitizes 20k documents on ${label} in time`, () => {
      const src = Array.from({ length: 20000 }, (_, i) => doc(`Qzv7-${String(i).padStart(5, '0')}-end!`, 1)).join(separator);
      const r = timed(src);
      expect(r.mapping).toHaveLength(20000);
      expect(r.sanitized.match(/Qzv7-\d{5}-end!/g)).toBeNull();
    }, 60000);
  }

  it('finishes in time on a long unterminated value', () => {
    expect(timed(String.raw`password=\"` + 'a'.repeat(200000)).mapping).toHaveLength(0);
  }, 60000);

  it('finishes in time on long backslash runs', () => {
    const run = '\\'.repeat(200000);
    for (const src of [
      `password${run}`,
      `password=${run}`,
      `password=${run}"abcdefgh`,
      String.raw`password=\"abcdefgh` + run,
      String.raw`password=\"abcdefgh` + run + '"',
      String.raw`password=\"` + String.raw`\\\"x`.repeat(50000),
      String.raw`password=\"` + String.raw`\\n`.repeat(50000),
    ]) {
      timed(src);
    }
  }, 120000);
});

describe('decoy pool exhaustion', () => {
  // Before the fix, the 19th distinct hostname (pool: 18) or the 763rd
  // distinct IPv4 (pool: 762 RFC 5737 addresses) made sanitize() loop forever.
  const distinct = (r: { mapping: { placeholder: string }[] }) => new Set(r.mapping.map((m) => m.placeholder)).size;

  it('handles more distinct hostnames than the realistic pool holds', () => {
    const src = Array.from({ length: 60 }, (_, i) => `host${i}.uscourts.gov`).join('\n');
    const r = engine.sanitize(src);
    expect(r.mapping).toHaveLength(60);
    expect(distinct(r)).toBe(60);
    // widened decoys stay on reserved example.* domains, so the guard still ignores them
    for (const m of r.mapping) expect(isLikelyDecoy('HOSTNAME', m.placeholder)).toBe(true);
    expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
  });

  it('handles more distinct IPv4 addresses than RFC 5737 has', () => {
    const src = Array.from({ length: 1000 }, (_, i) => `10.9.${i >> 8}.${i & 255}`).join('\n');
    const r = engine.sanitize(src);
    expect(r.mapping).toHaveLength(1000);
    expect(distinct(r)).toBe(1000);
    expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
  });

  it('handles more orgs than the decoy list', () => {
    const terms = Array.from({ length: 15 }, (_, i) => ({ value: `Agency ${String.fromCharCode(65 + i)}`, type: 'ORG' as const }));
    const src = terms.map((t) => t.value).join('; ');
    const r = engine.sanitize(src, { customTerms: terms });
    expect(distinct(r)).toBe(15);
    expect(engine.desanitize(r.sanitized, r.mapping)).toBe(src);
  });

  it('sanitizes a 60k-match log well inside a hook timeout', () => {
    // Overlap resolution and splicing were both quadratic: this took ~32 s.
    const src = Array.from({ length: 20000 }, (_, i) => `conn from 10.${(i >> 8) & 255}.${i & 255}.7 user${i}@corp.com ok`).join('\n');
    const t = Date.now();
    const r = engine.sanitize(src);
    // Generous for slow CI runners; the quadratic version took ~32 s.
    expect(Date.now() - t).toBeLessThan(10000);
    expect(r.sanitized).not.toContain('user42@corp.com');
  }, 20000);

  it('stays unique across calls that share an accumulated priorMapping', () => {
    const hosts = (from: number) => Array.from({ length: 30 }, (_, i) => `h${from + i}.example-corp.com`).join(' ');
    const first = engine.sanitize(hosts(0));
    const second = engine.sanitize(hosts(30), { priorMapping: first.mapping });
    expect(second.mapping).toHaveLength(60);
    expect(distinct(second)).toBe(60);
    expect(engine.desanitize(second.sanitized, second.mapping)).toBe(hosts(30));
  });
});
