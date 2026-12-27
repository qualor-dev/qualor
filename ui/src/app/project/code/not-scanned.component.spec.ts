import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { settle } from '../../../testing/fake-server';
import { type NotScannedFiles, NotScannedList } from './not-scanned.component';

const flat = (el: Element | null | undefined) => el?.textContent?.replace(/\s+/g, ' ').trim();

async function render(data: Partial<NotScannedFiles>) {
  TestBed.configureTestingModule({ providers: [provideRouter([])] });
  const fixture = TestBed.createComponent(NotScannedList);
  fixture.componentRef.setInput('data', {
    analysisId: 'a1',
    files: 1,
    binaryFiles: 0,
    entries: [],
    ...data,
  });
  await settle(fixture);
  return fixture.nativeElement as HTMLElement;
}

const entry = (reason: string, pattern: string | null = null) => ({
  path: `f/${reason}`,
  directory: false,
  files: 1,
  reason,
  pattern,
});

describe('NotScannedList', () => {
  it('lists a directory with its files, and a file, each with its reason', async () => {
    const root = await render({
      files: 1235,
      entries: [
        { ...entry('built-in', '**/build/**'), path: 'src/build', directory: true, files: 1234 },
        entry('hidden'),
      ],
    });
    const rows = [...root.querySelectorAll('tbody tr')].map((r) => [...r.children].map(flat));
    expect(rows).toEqual([
      ['src/build/', '1,234', 'Built-in exclude: **/build/**'],
      ['f/hidden', '1', 'Hidden file or folder: searched for secrets only'],
    ]);
  });

  it('says every reason in words, also one it does not know', async () => {
    const entries = [
      entry('config', 'legacy/**'),
      entry('not-included'),
      entry('gitignore'),
      entry('symlink'),
      entry('submodule'),
      entry('missing'),
      entry('other'),
      entry('a-newer-reason'),
    ];
    const root = await render({ files: entries.length, entries });
    expect([...root.querySelectorAll('tbody td:last-child')].map(flat)).toEqual([
      'qualor.yml: legacy/**',
      'Not in sources.include',
      'Ignored by .gitignore',
      'Symbolic link',
      'Submodule',
      'Not in the checkout',
      'Could not be scanned',
      'Could not be scanned',
    ]);
  });

  it('counts binary files and says when the list is cut', async () => {
    const whole = await render({ entries: [entry('hidden')] });
    expect(flat(whole)).not.toContain('binary');
    expect(flat(whole)).not.toContain('largest');
    expect(flat(whole)).not.toContain('Showing');
    TestBed.resetTestingModule();
    const cut = await render({
      files: 900,
      binaryFiles: 64,
      entries: [entry('hidden'), entry('other')],
    });
    expect(flat(cut)).toContain('64 binary files are not scanned either.');
    expect(flat(cut)).toContain('Showing 2 of 900 files, the largest entries first.');
  });

  it('links to the guide', async () => {
    const root = await render({ entries: [entry('hidden')] });
    expect(root.querySelector('a')?.getAttribute('href')).toBe(
      '/docs/languages-and-analyzers#what-is-scanned',
    );
  });
});
