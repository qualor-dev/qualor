import { describe, expect, it, vi } from 'vitest';
import { toTreeItem } from './tree';

/** Enough of `vscode` for toTreeItem. */
vi.mock('vscode', () => {
  class TreeItem {
    id?: string;
    description?: string;
    tooltip?: string;
    contextValue?: string;
    resourceUri?: unknown;
    iconPath?: unknown;
    command?: unknown;
    accessibilityInformation?: { label: string };
    constructor(
      readonly label: string,
      readonly collapsibleState: number,
    ) {}
  }
  class ThemeIcon {
    static readonly File = { id: 'file' };
    constructor(
      readonly id: string,
      readonly color?: unknown,
    ) {}
  }
  class ThemeColor {
    constructor(readonly id: string) {}
  }
  return {
    TreeItem,
    ThemeIcon,
    ThemeColor,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    Uri: {
      file: (p: string) => ({ scheme: 'file', path: p }),
      parse: () => {
        throw new Error('a file name is never parsed as a URI');
      },
    },
  };
});

describe('toTreeItem', () => {
  it('gives screen readers the label and description, not the tooltip alone', () => {
    const item = toTreeItem({
      id: 'engine.ruff',
      label: 'Ruff (Python)',
      description: 'not used yet',
      tooltip: 'No file of its languages has been opened yet.',
      icon: 'circle-outline',
    });
    expect(item.accessibilityInformation).toEqual({
      label: 'Ruff (Python), not used yet, No file of its languages has been opened yet.',
    });
  });

  it('takes the file icon from a path that holds #, ? or %', () => {
    const item = toTreeItem({
      id: 'issues.group.src/a#b?c%d.ts',
      label: 'a#b?c%d.ts',
      icon: 'file',
      resourceUri: 'src/a#b?c%d.ts',
    });
    expect(item.resourceUri).toEqual({ scheme: 'file', path: 'src/a#b?c%d.ts' });
  });
});
