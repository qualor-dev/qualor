import { describe, expect, it } from 'vitest';
import { addedLinesByPath } from './diff';

const DIFF = [
  'diff --git a/src/a.ts b/src/a.ts',
  'index 1111111..2222222 100644',
  '--- a/src/a.ts',
  '+++ b/src/a.ts',
  '@@ -1,2 +1,4 @@',
  ' one',
  '+two',
  '+++ not a header',
  ' three',
  'diff --git a/src/gone.ts b/src/gone.ts',
  'deleted file mode 100644',
  '--- a/src/gone.ts',
  '+++ /dev/null',
  '@@ -1 +0,0 @@',
  '-bye',
  'diff --git a/docs/new.md b/docs/new.md',
  'new file mode 100644',
  '--- /dev/null',
  '+++ b/docs/new.md',
  '@@ -0,0 +1,2 @@',
  '+# Title',
  '+text',
  '',
].join('\n');

describe('addedLinesByPath', () => {
  it('maps each file to the new numbers and texts of its added lines', () => {
    const files = addedLinesByPath(DIFF);
    expect([...files.keys()]).toEqual(['src/a.ts', 'docs/new.md']);
    expect([...(files.get('src/a.ts') ?? [])]).toEqual([
      [2, 'two'],
      [3, '++ not a header'],
    ]);
    expect([...(files.get('docs/new.md') ?? [])]).toEqual([
      [1, '# Title'],
      [2, 'text'],
    ]);
  });

  it('leaves out a deleted file and answers an empty map for no diff', () => {
    expect(addedLinesByPath(DIFF).has('src/gone.ts')).toBe(false);
    expect(addedLinesByPath('').size).toBe(0);
  });
});
