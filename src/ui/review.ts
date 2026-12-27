// Pure helpers for the review-and-refine interaction on the Outbound lane:
// paint decoys in the sanitized pane, and decide what a text selection can do
// (cloak a missed term / un-cloak a false positive / nothing).
//
// Deliberately DOM-free so it unit-tests in node. The design premise: users
// never EDIT sanitized text directly — a hand edit has no mapping entry, so it
// can't be restored and silently breaks occurrence consistency. Every change
// goes through the engine as a term or whitelist entry instead.

import type { MappingEntry, SanitizeOptions, SanitizeResult } from '../core/types';

/** A placeholder this document has issued. `mode` is the mode of the run that issued it; absent when unknown (imported bridge, older saved session). */
export interface IssuedEntry extends MappingEntry {
  mode?: 'realistic' | 'token';
}

/**
 * Mapping to pass as priorMapping when re-sanitizing a document, so values that
 * already have a placeholder keep it. Whitelisted originals are not carried. An
 * entry with a mode is carried only into that mode; one without is carried only
 * into realistic mode, and only if its placeholder is not token-shaped. Entries
 * are copied with count 0 so counts reflect only the new text.
 */
export function priorForResanitize(
  prev: IssuedEntry[] | undefined,
  mode: 'realistic' | 'token',
  whitelist: string[],
): MappingEntry[] {
  if (!prev || prev.length === 0) return [];
  const wl = new Set(whitelist);
  return prev
    .filter((e) => {
      if (wl.has(e.original)) return false;
      if (e.mode) return e.mode === mode;
      return mode === 'realistic' && !/^«[A-Z0-9_]+_\d+»$/.test(e.placeholder);
    })
    .map(({ type, original, placeholder }) => ({ type, original, placeholder, count: 0 }));
}

/**
 * The issued list with the mapping's new placeholders appended. Entries already
 * listed stay as they are.
 */
export function recordIssued(
  issued: IssuedEntry[],
  mapping: MappingEntry[],
  mode?: 'realistic' | 'token',
): IssuedEntry[] {
  const listed = new Set(issued.map((e) => e.placeholder));
  const out = [...issued];
  for (const { type, original, placeholder } of mapping) {
    if (listed.has(placeholder)) continue;
    listed.add(placeholder);
    out.push({ type, original, placeholder, count: 0, ...(mode ? { mode } : {}) });
  }
  return out;
}

/** Options for re-sanitizing a document that has already issued placeholders. */
export function resanitizeOptions(
  issued: IssuedEntry[],
  mode: 'realistic' | 'token',
  whitelist: string[],
): Required<Pick<SanitizeOptions, 'mode' | 'whitelist' | 'priorMapping' | 'reservedPlaceholders'>> {
  return {
    mode,
    whitelist,
    priorMapping: priorForResanitize(issued, mode, whitelist),
    reservedPlaceholders: issued.map((e) => e.placeholder),
  };
}

/** The missing entries that belong to the current mapping. */
export function presentGaps(gaps: MappingEntry[], current: MappingEntry[]): MappingEntry[] {
  const present = new Set(current.map((e) => e.placeholder));
  return gaps.filter((g) => present.has(g.placeholder));
}

/**
 * Drop mapping entries with count 0 (carried from priorMapping but absent from
 * this text) and audit items whose placeholder is not in the kept mapping.
 */
export function keepPresent(res: SanitizeResult): SanitizeResult {
  const mapping = res.mapping.filter((e) => e.count > 0);
  const kept = new Set(mapping.map((e) => e.placeholder));
  return {
    ...res,
    mapping,
    audit: res.audit.filter((a) => kept.has(a.placeholder)),
  };
}

export interface SanitizedSegment {
  text: string;
  /** The mapping entry when this segment is a decoy; undefined for untouched text. */
  entry?: MappingEntry;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Split sanitized output into untouched-text and decoy segments (longest
 * placeholder first, same discipline as the engine's desanitizeSegments) so
 * the UI can highlight exactly what was swapped — and, by omission, what wasn't.
 */
export function segmentizeSanitized(text: string, mapping: MappingEntry[]): SanitizedSegment[] {
  if (!mapping.length || !text) return [{ text }];
  const byPlaceholder = new Map(mapping.map((e) => [e.placeholder, e]));
  const re = new RegExp(
    [...byPlaceholder.keys()].sort((a, b) => b.length - a.length).map(escapeRe).join('|'),
    'g',
  );
  const out: SanitizedSegment[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push({ text: text.slice(last, m.index) });
    out.push({ text: m[0], entry: byPlaceholder.get(m[0])! });
    last = m.index + m[0].length;
    if (m.index === re.lastIndex) re.lastIndex++;
  }
  if (last < text.length) out.push({ text: text.slice(last) });
  return out;
}

export type SelectionAction =
  | { kind: 'cloak'; value: string }
  | { kind: 'uncloak'; entry: MappingEntry }
  | { kind: 'blocked'; reason: string };

/**
 * What can we do with a selection?
 * - exactly a decoy (or its original) → un-cloak (whitelist the original)
 * - plain leftover text → cloak it everywhere
 * - selections that CROSS a decoy, span lines, or contain the term-syntax
 *   separator can't become a clean term → blocked, with a human reason.
 */
export function decideSelectionAction(raw: string, mapping: MappingEntry[]): SelectionAction {
  const value = raw.trim();
  if (!value) return { kind: 'blocked', reason: 'empty selection' };

  const asDecoy = mapping.find((e) => e.placeholder === value);
  if (asDecoy) return { kind: 'uncloak', entry: asDecoy };
  const asOriginal = mapping.find((e) => e.original === value);
  if (asOriginal) return { kind: 'uncloak', entry: asOriginal };

  if (/\r|\n/.test(value)) {
    return { kind: 'blocked', reason: 'select a single phrase (terms are one line each)' };
  }
  if (value.includes('|')) {
    return { kind: 'blocked', reason: '“|” can’t be part of a term (it separates the type)' };
  }
  const crossed = mapping.find((e) => value.includes(e.placeholder) || e.placeholder.includes(value));
  if (crossed) {
    return { kind: 'blocked', reason: 'selection overlaps a decoy — select only the missed text' };
  }
  return { kind: 'cloak', value };
}
