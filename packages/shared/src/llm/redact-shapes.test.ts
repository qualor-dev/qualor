import { describe, expect, it } from 'vitest';
import { isIdentChain, isPlaceholderForm, spaceClosedTemplates } from './redact';

/**
 * Pins the three value shapes of a labelled value (`password: …` in prose): a member chain, a
 * placeholder form and a closed template are code or text around a secret, not a secret, so a value
 * of one of these shapes is kept. A shape that matched more would send a secret to an AI provider;
 * one that matched less would hide code.
 * The reference regexes below are the one-piece originals; the functions must agree with them on
 * every value, by example and on a generated corpus.
 */
// Built from strings so that the originals stay in one piece, as they were.
const REFERENCE_IDENT_CHAIN = new RegExp(
  String.raw`^!?[A-Za-z_$][\w$]{0,256}(?:\??\.[A-Za-z_$][\w$]{0,256}){0,16}(?:\[[^\]]{0,64}\]|<[^>]{0,64}>)*$`,
);
const REFERENCE_PLACEHOLDER_FORM = new RegExp(
  String.raw`^(?:<[^<>]{0,256}>|\{[\w.-]{1,256}\}|\$(?:[A-Z_][A-Z0-9_]{0,256}|[a-z_][a-z_]{0,256})|\$[eE][nN][vV]:\S{1,256}|%[A-Za-z_]\w{0,256}%)$`,
);
const REFERENCE_CLOSED_TEMPLATE = new RegExp(
  String.raw`\$\{[^{}\s]{0,256}\}(?::[A-Za-z_]{1,64}(?:_\d{1,4})?:)?|\$\{\{[^{}]{0,256}\}\}|\{\{[^{}]{0,256}\}\}|\$\([A-Za-z_][\w.-]{0,256}\)|%\(\w{1,64}\)[a-z]`,
  'g',
);

const reference = {
  identChain: (v: string) => REFERENCE_IDENT_CHAIN.test(v),
  placeholderForm: (v: string) => REFERENCE_PLACEHOLDER_FORM.test(v),
  closedTemplates: (v: string) => v.replace(REFERENCE_CLOSED_TEMPLATE, ' '),
};

const long = (char: string, n: number) => char.repeat(n);

describe('isIdentChain', () => {
  it.each([
    'a',
    'config',
    '!config',
    'config.passwordValue',
    'a.b?.cdefghij',
    'a?.b?.c',
    '$a.$b._c',
    'tokens[0]',
    'tokens[0][1]',
    'Token$1<T>',
    'Token$1<T,String>',
    'config.password[0]<X>',
    'a[]',
    'a<>',
    'a<<x>',
    'a[x][y]<z><w>',
    `${long('a', 257)}`,
    `a.${long('b', 257)}`,
    `a${long('.b', 16)}`,
    `a[${long('x', 64)}]`,
    `a<${long('x', 64)}>`,
  ])('matches %s', (value) => {
    expect(isIdentChain(value)).toBe(true);
    expect(reference.identChain(value)).toBe(true);
  });

  it.each([
    '',
    '!',
    '!!a',
    '1a',
    'a.',
    '.a',
    'a..b',
    'a.1b',
    'a?b',
    'a?.',
    'a-b',
    'a b',
    'a[',
    'a]',
    'a[x',
    'a[x]]',
    'a[x]y',
    'a<x>y',
    'a[[x]]',
    'a[x]a',
    'a(b)',
    `${long('a', 258)}`,
    `a.${long('b', 258)}`,
    `a${long('.b', 17)}`,
    `a[${long('x', 65)}]`,
    `a<${long('x', 65)}>`,
    'a.b\n',
  ])('does not match %s', (value) => {
    expect(isIdentChain(value)).toBe(false);
    expect(reference.identChain(value)).toBe(false);
  });
});

describe('isPlaceholderForm', () => {
  it.each([
    '<name>',
    '<a b c>',
    '<>',
    '{name}',
    '{a.b-c_d}',
    '$NAME',
    '$_',
    '$A1_2',
    '$name',
    '$env',
    '$_name',
    '$na_me',
    '$env:NAME',
    '$ENV:name',
    '$Env:a.b',
    '$eNv:x',
    '%NAME%',
    '%_a1%',
    `<${long('a', 256)}>`,
    `{${long('a', 256)}}`,
    `$${long('A', 257)}`,
    `$${long('a', 257)}`,
    `$env:${long('x', 256)}`,
    `%${long('a', 257)}%`,
  ])('matches %s', (value) => {
    expect(isPlaceholderForm(value)).toBe(true);
    expect(reference.placeholderForm(value)).toBe(true);
  });

  it.each([
    '',
    '<a<b>',
    '<a>b',
    'x<a>',
    '<a',
    '{}',
    '{a b}',
    '{a$b}',
    '{a}x',
    '$',
    '$1',
    '$hunter2go',
    '$Mixed_case',
    '$Name',
    '$nAME',
    '$a1',
    '$env:',
    '$envx:a',
    '$env:a b',
    '%a',
    '%1a%',
    '%a%x',
    '%a b%',
    '%%',
    `<${long('a', 257)}>`,
    `{${long('a', 257)}}`,
    `$${long('A', 258)}`,
    `$${long('a', 258)}`,
    `$env:${long('x', 257)}`,
    `%${long('a', 258)}%`,
  ])('does not match %s', (value) => {
    expect(isPlaceholderForm(value)).toBe(false);
    expect(reference.placeholderForm(value)).toBe(false);
  });
});

describe('spaceClosedTemplates', () => {
  it.each([
    ['${a}', ' '],
    ['${}', ' '],
    ['${USER}:${PASS}', ' : '],
    ['${names}:names:', ' '],
    ['${names}:names_1:', ' '],
    ['${names}:names_1234:', ' '],
    ['${names}:names_12345:', ' :names_12345:'],
    ['${names}:names1:', ' :names1:'],
    ['${a b}', '${a b}'],
    ['${{a.b}}', ' '],
    ['${{a b}}', ' '],
    ['{{a b}}', ' '],
    ['{{.Values.x}}', ' '],
    ['$(NAME)', ' '],
    ['$(a.b-c)', ' '],
    ['$(1a)', '$(1a)'],
    ['$(a b)', '$(a b)'],
    ['%(name)s', ' '],
    ['%(name)S', '%(name)S'],
    ['%(name)', '%(name)'],
    ['%()s', '%()s'],
    ['{{${a}}}', '{{ }}'],
    ['${a}{{b}}', '  '],
    ['x${a}y', 'x y'],
    ['${a}${b}', '  '],
    ['${${a}}', '${ }'],
    [`\${${long('x', 256)}}`, ' '],
    [`\${${long('x', 257)}}`, `\${${long('x', 257)}}`],
    [`{{${long('x', 256)}}}`, ' '],
    [`{{${long('x', 257)}}}`, `{{${long('x', 257)}}}`],
    [`$(a${long('x', 256)})`, ' '],
    [`$(a${long('x', 257)})`, `$(a${long('x', 257)})`],
    [`%(${long('x', 64)})s`, ' '],
    [`%(${long('x', 65)})s`, `%(${long('x', 65)})s`],
    [`\${a}:${long('n', 64)}:`, ' '],
    [`\${a}:${long('n', 65)}:`, ` :${long('n', 65)}:`],
  ])('turns %s into one space per template: %j', (value, expected) => {
    expect(reference.closedTemplates(value)).toBe(expected);
    expect(spaceClosedTemplates(value)).toBe(expected);
  });
});

describe('the shapes agree with their one-piece originals on generated values', () => {
  const pieces = [
    '!',
    '$',
    '{',
    '}',
    '{{',
    '}}',
    '(',
    ')',
    '[',
    ']',
    '<',
    '>',
    '.',
    '?.',
    ':',
    '_',
    '-',
    '%',
    ' ',
    '${',
    '$(',
    '%(',
    'env',
    'ENV',
    'a',
    'B',
    '1',
    'name',
    'NAME',
    'x_1',
    's',
    'S',
    '\n',
    ':a:',
    '_12',
  ];
  // A seeded xorshift32 keeps the corpus the same on every run. Its arithmetic stays in 32 bits: a
  // multiplying generator in plain numbers passes 2^53, loses its low bits and repeats early.
  let state = 20_261_209;
  const next = (n: number): number => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) % n;
  };
  const values = Array.from({ length: 6_000 }, () => {
    const count = 1 + next(9);
    return Array.from({ length: count }, () => pieces[next(pieces.length)]).join('');
  });

  it('isIdentChain', () => {
    const wrong = values.filter((v) => isIdentChain(v) !== reference.identChain(v));
    expect(wrong).toEqual([]);
  });

  it('isPlaceholderForm', () => {
    const wrong = values.filter((v) => isPlaceholderForm(v) !== reference.placeholderForm(v));
    expect(wrong).toEqual([]);
  });

  it('spaceClosedTemplates', () => {
    const wrong = values.filter((v) => spaceClosedTemplates(v) !== reference.closedTemplates(v));
    expect(wrong).toEqual([]);
  });
});

describe('the shapes are read in linear time', () => {
  it.each([
    ['a long chain', `${'a.'.repeat(20_000)}!`],
    ['a long index run', `a${'[x]'.repeat(20_000)}!`],
    ['a long angle run', `a${'<x>'.repeat(20_000)}!`],
    ['a long run of words', `${'a'.repeat(40_000)}!`],
    ['templates', `${'${a}'.repeat(20_000)}!`],
    ['open templates', `${'${'.repeat(20_000)}!`],
    ['open double braces', `${'{{'.repeat(20_000)}!`],
    ['open command templates', `${'$(a'.repeat(20_000)}!`],
    ['placeholders', `{${'a'.repeat(40_000)}`],
    ['environment placeholders', `$env:${'a'.repeat(40_000)} `],
  ])('%s', (_name, value) => {
    const started = performance.now();
    isIdentChain(value);
    isPlaceholderForm(value);
    spaceClosedTemplates(value);
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});
