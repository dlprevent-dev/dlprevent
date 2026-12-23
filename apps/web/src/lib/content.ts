import type { Alert, ContentFinding, ContentPattern } from './types';

export const BUILTINS = [
  ['credit_card', 'Credit card', '13–19 digits, check digit'],
  ['iban', 'IBAN', 'check digits'],
  ['cnic', 'CNIC', 'Pakistani identity card, 13 digits; has no check digit, so any lone 13-digit number counts'],
  ['email', 'E-mail address', ''],
  ['swiss_ahv', 'AHV number', '756.…, check digit'],
] as const;

export const UNSCANNABLE: Record<string, string> = {
  too_big: 'too big', encrypted: 'encrypted', corrupt: 'damaged', unsupported: 'unknown format',
  timeout: 'took too long', io: 'not readable', no_text_layer: 'no text, only a picture',
};

/** The patterns of a rule the way they are typed: a line per keyword or
 *  regular expression, a box per builtin. */
export interface PatternForm { keywords: string; whole_word: boolean; case_sensitive: boolean; regexes: string; builtins: string[] }

const lines = (s: string) => s.split('\n').map((l) => l.trim()).filter(Boolean);

// ponytail: one pair of switches for all keywords of a rule. The API takes
// them per keyword; a rule made there with mixed ones is evened out on saving.
export function toForm(patterns: ContentPattern[]): PatternForm {
  const keywords = patterns.flatMap((p) => ('keyword' in p ? [p.keyword] : []));
  return {
    keywords: keywords.map((k) => k.text).join('\n'),
    whole_word: keywords[0]?.whole_word ?? true,
    case_sensitive: keywords[0]?.case_sensitive ?? false,
    regexes: patterns.flatMap((p) => ('regex' in p ? [p.regex.expr] : [])).join('\n'),
    builtins: patterns.flatMap((p) => ('builtin' in p ? [p.builtin] : [])),
  };
}

export function fromForm(f: PatternForm): ContentPattern[] {
  return [
    ...f.builtins.map((builtin) => ({ builtin })),
    ...lines(f.keywords).map((text) => ({ keyword: { text, whole_word: f.whole_word, case_sensitive: f.case_sensitive } })),
    ...lines(f.regexes).map((expr) => ({ regex: { expr } })),
  ];
}

/** "Credit card, 3 keywords, 1 regex" */
export function describe(patterns: ContentPattern[]): string {
  const f = toForm(patterns);
  const many = (n: number, one: string, more: string) => (n ? [`${n} ${n === 1 ? one : more}`] : []);
  return [
    ...f.builtins.map((b) => BUILTINS.find(([k]) => k === b)?.[1] ?? b),
    ...many(lines(f.keywords).length, 'keyword', 'keywords'),
    ...many(lines(f.regexes).length, 'regex', 'regexes'),
  ].join(', ');
}

/** The content rules an alert hit. Masked samples only: the agent never
 *  passes on what it found. */
export function contentOf(a: Alert): ContentFinding[] {
  return a.kind === 'endpoint' ? ((a.detail ?? {}) as { content?: ContentFinding[] }).content ?? [] : [];
}

export function findingLabel(f: ContentFinding): string {
  return `${f.name} ${f.unscannable ? '(not scannable)' : `×${f.count}`}`;
}
