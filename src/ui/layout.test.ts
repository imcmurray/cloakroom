import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';

// Checks on the stylesheet source. There is no layout engine here, so these
// cannot prove the page fits a phone; they check the CSS contract that lets long
// values wrap. A small cascade is evaluated so the tests do not depend on
// whether a property is set on an element or inherited from an ancestor.

const read = (path: string): string =>
  readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8');

interface Rule {
  selector: string; // one selector, comma lists already split
  decls: [string, string][];
  media: string | null; // enclosing conditional at-rule, null at top level
  order: number;
}

function parseCss(source: string): Rule[] {
  const css = source.replace(/\/\*[\s\S]*?\*\//g, '');
  const rules: Rule[] = [];
  const walk = (text: string, media: string | null) => {
    let i = 0;
    while (i < text.length) {
      const open = text.indexOf('{', i);
      if (open === -1) return;
      // Drop statements such as `@import …;` that precede the block.
      const head = text.slice(i, open).split(';').pop()!.trim();
      let depth = 1;
      let j = open + 1;
      for (; j < text.length && depth > 0; j++) {
        if (text[j] === '{') depth++;
        else if (text[j] === '}') depth--;
      }
      const body = text.slice(open + 1, j - 1);
      i = j;
      if (/^@(media|supports|container)\b/.test(head)) walk(body, head);
      else if (/^@layer\b/.test(head)) walk(body, media);
      else if (!head.startsWith('@')) {
        const decls = body
          .split(';')
          .filter((d) => d.includes(':'))
          .map((d): [string, string] => {
            const at = d.indexOf(':');
            return [d.slice(0, at).trim().toLowerCase(), d.slice(at + 1).trim().toLowerCase()];
          });
        for (const selector of head.split(',')) {
          rules.push({ selector: selector.trim(), decls, media, order: rules.length });
        }
      }
    }
  };
  walk(css, null);
  return rules;
}

interface El {
  tag: string;
  id?: string;
  classes?: string[];
  attrs?: string[];
}
/** An element and its ancestors, outermost first. The last entry is the element. */
type Path = El[];

const el = (tag: string, classes = '', extra: Partial<El> = {}): El => ({
  tag,
  classes: classes ? classes.split(' ') : [],
  ...extra,
});

// Pseudo-classes that only hold in some interaction state, and pseudo-elements,
// do not describe the element at rest.
const STATE = /::|:(hover|focus|focus-visible|focus-within|active|disabled|empty|before|after)\b/;

function matchCompound(compound: string, e: El, isRoot: boolean): boolean {
  if (STATE.test(compound)) return false;
  if (compound.includes(':root') && !isRoot) return false;
  const bare = compound.replace(/:[\w-]+(\([^)]*\))?/g, '');
  const parts = bare.match(/\*|\[[^\]]*\]|[.#]?[\w-]+/g) ?? [];
  return parts.every((p) => {
    if (p === '*') return true;
    if (p.startsWith('.')) return e.classes?.includes(p.slice(1)) ?? false;
    if (p.startsWith('#')) return e.id === p.slice(1);
    if (p.startsWith('[')) return e.attrs?.includes(p.slice(1).split(/[~|^$*=\]]/)[0]) ?? false;
    return e.tag === p.toLowerCase();
  });
}

function matches(selector: string, path: Path): boolean {
  // Sibling combinators are not used for the elements checked here.
  if (/[+~](?![^[]*\])/.test(selector)) return false;
  const tokens = selector.replace(/\s*>\s*/g, ' > ').trim().split(/\s+/);
  const go = (t: number, p: number): boolean => {
    if (!matchCompound(tokens[t], path[p], p === 0)) return false;
    if (t === 0) return true;
    if (tokens[t - 1] === '>') return p > 0 && go(t - 2, p - 1);
    for (let a = p - 1; a >= 0; a--) if (go(t - 1, a)) return true;
    return false;
  };
  return go(tokens.length - 1, path.length - 1);
}

function specificity(selector: string): number {
  const ids = selector.match(/#[\w-]+/g)?.length ?? 0;
  const classes = selector.match(/\.[\w-]+|\[[^\]]*\]|(?<!:):[\w-]+/g)?.length ?? 0;
  const tags = selector.match(/(^|[\s>])[a-z][\w-]*/gi)?.length ?? 0;
  return ids * 10000 + classes * 100 + tags;
}

const rules = parseCss(read('src/ui/styles.css'));
const mediaContexts = [...new Set(rules.map((r) => r.media).filter((m): m is string => m !== null))];

/** Winning value among the rules on this element itself, for any of the property names. */
function own(path: Path, props: string[], media: string | null = null): [string, string] | undefined {
  let best: { rank: number[]; decl: [string, string] } | undefined;
  for (const rule of rules) {
    if (rule.media !== null && rule.media !== media) continue;
    if (!matches(rule.selector, path)) continue;
    for (const [prop, raw] of rule.decls) {
      if (!props.includes(prop)) continue;
      const rank = [raw.includes('!important') ? 1 : 0, specificity(rule.selector), rule.order];
      const diff = best ? rank.map((n, i) => n - best!.rank[i]).find((d) => d !== 0) ?? 0 : 0;
      if (!best || diff >= 0) best = { rank, decl: [prop, raw.replace(/\s*!important/, '')] };
    }
  }
  return best?.decl;
}

/** Value of an inherited property: the element's own, else the nearest ancestor's. */
function inherited(path: Path, props: string[], media: string | null = null): string | undefined {
  for (let n = path.length; n > 0; n--) {
    const value = own(path.slice(0, n), props, media)?.[1];
    if (value !== undefined && value !== 'inherit') return value;
  }
  return undefined;
}

// The element trees, as Workspace.tsx and App.tsx render them.
const root: Path = [
  el('html', '', { attrs: ['data-theme', 'lang'] }),
  el('body'),
  el('div', '', { id: 'root' }),
  el('div', 'app'),
];
const deck: Path = [...root, el('main', 'grid'), el('div', 'deck')];
const stage: Path = [...deck, el('section', 'stage')];
const lane: Path = [...stage, el('div', 'lane')];
const panes: Path = [...lane, el('div', 'panes')];
const pane: Path = [...panes, el('div', 'pane')];

const audit: Path = [...stage, el('div', 'audit')];
const auditList: Path = [...audit, el('ul')];
const auditRow: Path = [...auditList, el('li')];
const rowTag: Path = [...auditRow, el('span', 'tag')];
const rowMask: Path = [...auditRow, el('span', 'mask')];
const rowArrow: Path = [...auditRow, el('span', 'to')];
const rowCode: Path = [...auditRow, el('code')];
const rowCount: Path = [...auditRow, el('span', 'count')];
const rowButton: Path = [...auditRow, el('button', 'ghost sm uncloak', { attrs: ['title'] })];

const actionbar: Path = [...lane, el('div', 'actionbar', { attrs: ['role'] })];
const selQuote: Path = [...actionbar, el('span', 'sel-quote')];
const selQuoteCode: Path = [...selQuote, el('code')];
const warn: Path = [...lane, el('p', 'warn')];
const chip: Path = [...pane, el('div', 'legend'), el('span', 'chip')];
const swatch: Path = [...chip, el('i', '', { attrs: ['style', 'aria-hidden'] })];
const flash: Path = [...root, el('div', 'flash', { attrs: ['role'] })];

const WRAP = ['overflow-wrap', 'word-wrap'];

function expectBreaksAnywhere(path: Path) {
  expect(inherited(path, WRAP), 'outside media queries').toBe('anywhere');
  // The same at every width: no conditional block may undo it.
  for (const media of mediaContexts) expect(inherited(path, WRAP, media), media).toBe('anywhere');
}

function expectNotNowrap(path: Path) {
  for (const media of [null, ...mediaContexts]) {
    expect(inherited(path, ['white-space', 'text-wrap', 'text-wrap-mode'], media) ?? '').not.toMatch(/nowrap|^pre$/);
  }
}

describe('audit rows fit narrow screens', () => {
  it('criterion 1: .audit li wraps its items, outside any media query', () => {
    for (const media of [null, ...mediaContexts]) {
      const decl = own(auditRow, ['flex-wrap', 'flex-flow'], media);
      expect(decl?.[1].split(/\s+/), media ?? 'top level').toContain('wrap');
    }
  });

  it.each([
    ['.tag', rowTag],
    ['.mask', rowMask],
    ['code', rowCode],
  ])('criterion 2: audit row %s breaks anywhere', (_name, path) => {
    expectBreaksAnywhere(path);
  });

  it.each([
    ['.tag', rowTag],
    ['.mask', rowMask],
    ['code', rowCode],
  ])('criterion 2: audit row %s is never nowrap', (_name, path) => {
    expectNotNowrap(path);
  });

  it('edge case 1: the un-cloak button stays at the right edge of its line', () => {
    const margin = own(rowButton, ['margin-left', 'margin', 'margin-inline-start']);
    const parts = margin?.[1].split(/\s+/) ?? [];
    const left = margin?.[0] === 'margin' ? parts[3] ?? parts[1] ?? parts[0] : parts[0];
    expect(left).toBe('auto');
  });

  it('edge cases 2 and 3: nothing in a row is truncated, boxed in a scroller or hidden', () => {
    const paths = [audit, auditList, auditRow, rowTag, rowMask, rowArrow, rowCode, rowCount, rowButton];
    for (const path of paths) {
      for (const media of [null, ...mediaContexts]) {
        const name = `${path[path.length - 1].tag}.${path[path.length - 1].classes?.join('.')} ${media ?? ''}`;
        expect(own(path, ['text-overflow'], media)?.[1], name).not.toBe('ellipsis');
        for (const prop of ['overflow', 'overflow-x']) {
          expect(own(path, [prop], media)?.[1] ?? '', name).not.toMatch(/hidden|clip|auto|scroll/);
        }
        expect(own(path, ['display'], media)?.[1], name).not.toBe('none');
      }
    }
  });
});

describe('other long values wrap', () => {
  it.each([
    ['.actionbar .sel-quote', selQuote],
    ['.actionbar .sel-quote code', selQuoteCode],
    ['.warn', warn],
    ['.legend .chip', chip],
    ['.flash', flash],
  ])('criterion 3: %s breaks anywhere', (_name, path) => {
    expectBreaksAnywhere(path);
    expectNotNowrap(path);
  });

  it('edge case 6: the legend colour swatch keeps its size', () => {
    expect(own(swatch, ['width'])?.[1]).toMatch(/^\d/);
    expect(own(swatch, ['height'])?.[1]).toMatch(/^\d/);
    // In a flex chip a long wrapping name would squeeze a shrinkable swatch.
    if (/flex/.test(own(chip, ['display'])?.[1] ?? '')) {
      const flex = own(swatch, ['flex', 'flex-shrink'])?.[1] ?? '';
      const fixed = flex === 'none' || flex === '0' || /^\d+ 0( |$)/.test(flex);
      const floor = own(swatch, ['min-width'])?.[1] === own(swatch, ['width'])?.[1];
      expect(fixed || floor, 'flex-shrink: 0, flex: none or a min-width').toBe(true);
    }
  });
});

describe('nothing is masked to hide overflow', () => {
  it.each([
    ['html', root.slice(0, 1)],
    ['body', root.slice(0, 2)],
    ['#root', root.slice(0, 3)],
    ['.app', root],
    ['.grid', deck.slice(0, -1)],
    ['.deck', deck],
    ['.stage', stage],
    ['.lane', lane],
    ['.lane.collapsed', [...stage, el('div', 'lane collapsed')]],
    ['.panes', panes],
    ['.pane', pane],
    ['.audit', audit],
  ])('criterion 4: %s does not hide or clip overflow', (_name, path) => {
    const offending = rules
      .filter((r) => matches(r.selector, path))
      .flatMap((r) => r.decls
        .filter(([p, v]) => (p === 'overflow' || p === 'overflow-x') && /\b(hidden|clip)\b/.test(v))
        .map(([p, v]) => `${r.media ?? ''} ${r.selector} { ${p}: ${v} }`.trim()));
    expect(offending).toEqual([]);
  });

  it('criterion 5: no width media query hides an element', () => {
    const offending = rules
      .filter((r) => r.media !== null && /width/.test(r.media))
      .filter((r) => r.decls.some(([p, v]) =>
        (p === 'display' && /^none\b/.test(v)) || (p === 'visibility' && /^hidden\b/.test(v))))
      .map((r) => `${r.media} ${r.selector}`);
    expect(offending).toEqual([]);
  });

  it('criterion 6: the viewport meta tag is unchanged', () => {
    const tags = read('index.html').match(/<meta[^>]*name="viewport"[^>]*>/g) ?? [];
    expect(tags).toHaveLength(1);
    expect(tags[0]).toContain('content="width=device-width, initial-scale=1.0"');
  });
});
