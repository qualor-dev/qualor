/**
 * Model and task words that must stay inert in every Markdown surface Qualor writes (the AI review
 * section and the prompt for an agent). Each entry is a name and the value. Special characters are
 * written as `\u` escapes, never raw.
 */
export const HOSTILE_CORPUS: readonly (readonly [string, string])[] = [
  ['a link', '[x](https://e.example)'],
  ['a mention', '@all and @group/sub'],
  ['references', '#12 !12 ~label %milestone &epic $snippet'],
  ['HTML', '<img src=x onerror=y> <details></details> <script>alert(1)</script>'],
  ['a quick action', '/close\n/merge'],
  ['a heading and a quote', '# heading\n> quote\n| a | b |'],
  ['fences', '```\n~~~\n````'],
  ['a forged marker', '<!-- qualor:summary 01920000-0000-7000-8000-000000000000 -->'],
  ['invisible and bidirectional characters', 'a\u200bb\u202ec\u2028d\u0000e\ufeff'],
  ['backtick runs', '`'.repeat(300)],
  ['an end of the block', '</details>\n```\n</details>'],
  ['a hash and a key', 'deadbeef0123 GH-26 JIRA-12'],
  ['long words', 'w'.repeat(3_000)],
];
