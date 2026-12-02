import { describe, expect, it } from 'vitest';
import { blankNonMarkup, rulesetRefs } from './pmd-ruleset';

/** The regex the scanner replaced: the reference for inputs where it is fast. */
const OLD = /<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>/g;
const old = (text: string) => text.replace(OLD, (m) => ' '.repeat(m.length));

describe('blankNonMarkup', () => {
  it('blanks comments, CDATA sections and processing instructions like the regex did', () => {
    const samples = [
      '<?xml version="1.0"?><ruleset><!-- <rule ref="a"/> --><rule ref="b"/></ruleset>',
      '<a><![CDATA[ <rule ref="x"/> ]]><?pi ?><!---->text<!-->',
      '<!-- one --><!-- two --> tail <?>',
      '<!-- never closed <rule ref="a"/>',
      '<![CDATA[ open <?pi ?> <!-- c --> x',
      '<?>x?>',
      '',
      'no markup',
    ];
    for (const s of samples) expect(blankNonMarkup(s)).toBe(old(s));
  });

  it('finishes fast on many unterminated openers', () => {
    const start = performance.now();
    for (const opener of ['<!--', '<![CDATA[', '<?']) {
      const text = `${opener}x`.repeat(10_000);
      expect(blankNonMarkup(text)).toBe(text);
    }
    expect(blankNonMarkup(`${'<!--'.repeat(12_500)}<rule ref="a.xml"/>`)).toContain('<rule');
    expect(performance.now() - start).toBeLessThan(500);
  });

  it('still lets rulesetRefs read the rules around unterminated openers', () => {
    const bytes = Buffer.from(`<ruleset>${'<!--'.repeat(5_000)}<rule ref="a.xml"/></ruleset>`);
    expect(rulesetRefs(bytes)).toEqual({ refs: ['a.xml'] });
  });
});
