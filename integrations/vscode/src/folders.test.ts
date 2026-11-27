import { describe, expect, it } from 'vitest';
import { folderKey } from './folders';

describe('folderKey', () => {
  it('gives one key to the spellings of a Windows folder URI', () => {
    expect(folderKey('file:///e%3A/Personal/qualor', 'win32')).toBe(
      folderKey('file:///E:/Personal/qualor/', 'win32'),
    );
  });

  it('keeps POSIX folder keys case-sensitive and other schemes as they are', () => {
    expect(folderKey('file:///home/Me/Repo/', 'linux')).toBe('file:///home/Me/Repo');
    expect(folderKey('file:///home/me/repo', 'linux')).not.toBe(
      folderKey('file:///home/Me/Repo', 'linux'),
    );
    expect(folderKey('vscode-remote://ssh-remote+h/Repo/', 'linux')).toBe(
      'vscode-remote://ssh-remote+h/Repo/',
    );
  });

  it('keeps a non-empty authority apart', () => {
    expect(folderKey('file://host/share/x', 'linux')).not.toBe(
      folderKey('file:///share/x', 'linux'),
    );
    expect(folderKey('file://host/share/x', 'linux')).not.toBe(
      folderKey('file://other/share/x', 'linux'),
    );
    expect(folderKey('file://HOST/share/x/', 'linux')).toBe(
      folderKey('file://host/share/x', 'linux'),
    );
  });

  it('keeps the root', () => {
    expect(folderKey('file:///', 'linux')).toBe('file:///');
  });
});
