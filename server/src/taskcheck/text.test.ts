import { describe, expect, it } from 'vitest';
import {
  HTML_INPUT_MAX_CHARS,
  TASK_BODY_CHARS,
  TASK_KEY_CHARS,
  TASK_TITLE_CHARS,
  cutTo,
  htmlToText,
  jiraKeysFor,
  normalizeNewlines,
} from './text';

describe('caps', () => {
  it('pins the plan values', () => {
    expect(TASK_TITLE_CHARS).toBe(255);
    expect(TASK_BODY_CHARS).toBe(12_000);
    expect(HTML_INPUT_MAX_CHARS).toBe(262_144);
    // Ruling S25.
    expect(TASK_KEY_CHARS).toBe(255);
  });
});

describe('jiraKeysFor', () => {
  it('finds ticked keys only, in order, case-insensitively', () => {
    expect(
      jiraKeysFor('feature/proj-412-export fixes PROJ-412 and OPS-7; UTF-8, CVE-2026-1234', [
        'PROJ',
        'OPS',
      ]),
    ).toEqual(['PROJ-412', 'OPS-7']);
    expect(jiraKeysFor('feature_PROJ-12', ['PROJ'])).toEqual(['PROJ-12']);
    expect(jiraKeysFor('xPROJ-12 PROJ2-5', ['PROJ'])).toEqual([]);
    expect(jiraKeysFor('anything', [])).toEqual([]);
  });

  it('orders by position across projects, escapes the key and bounds the number', () => {
    expect(jiraKeysFor('OPS-7 then PROJ-1, ops-7', ['PROJ', 'OPS'])).toEqual(['OPS-7', 'PROJ-1']);
    expect(jiraKeysFor('AXB-1 A.B-2', ['A.B'])).toEqual(['A.B-2']);
    expect(jiraKeysFor('PROJ-12345678901 PROJ-1234567890', ['PROJ'])).toEqual(['PROJ-1234567890']);
  });
});

describe('htmlToText', () => {
  it('turns lists, breaks and entities into text', () => {
    expect(
      htmlToText(
        '<p>Export&nbsp;<b>CSV</b></p><ul><li>UTF-8 &amp; BOM</li><li>header row</li></ul>',
      ),
    ).toEqual({ text: 'Export CSV\n- UTF-8 & BOM\n- header row', cut: false });
  });

  it('drops scripts and handles 256 KiB of nesting in under 200 ms', () => {
    expect(htmlToText('<script>alert(1)</script><iframe src=x></iframe>ok').text).toBe('ok');
    const started = performance.now();
    const { text } = htmlToText('<div>'.repeat(40_000) + 'x');
    expect(performance.now() - started).toBeLessThan(200);
    expect(text).toBe('x');
  });

  it('drops style and comments with their content, keeps link text only', () => {
    expect(htmlToText('a<style>p{color:red}</style><!-- hidden <b>x</b> -->b').text).toBe('ab');
    expect(htmlToText('see <a href="http://x/?a=1&b=2">the docs</a>.').text).toBe('see the docs.');
    expect(htmlToText('a<SCRIPT>x</ScRiPt >b').text).toBe('ab');
    expect(htmlToText('a<script>never closed').text).toBe('a');
    expect(htmlToText('a<!-- never closed').text).toBe('a');
    expect(htmlToText('a<!DOCTYPE html>b').text).toBe('ab');
  });

  it('keeps a lone less-than sign and an unterminated tag does not hang', () => {
    expect(htmlToText('1 < 2 and 3 > 2').text).toBe('1 < 2 and 3 > 2');
    expect(htmlToText('x<div').text).toBe('x');
  });

  it('breaks lines for br and block ends, cells become spaces', () => {
    expect(htmlToText('a<br>b<br/>c').text).toBe('a\nb\nc');
    expect(htmlToText('<h1>T</h1><blockquote>q</blockquote><pre>c</pre>').text).toBe('T\nq\nc');
    expect(htmlToText('<table><tr><td>a</td><th>b</th></tr><tr><td>c</td></tr></table>').text).toBe(
      'a b\nc',
    );
    expect(htmlToText('intro<li>one<li>two').text).toBe('intro\n- one\n- two');
  });

  it('collapses spaces and tabs, trims lines, caps blank lines at one', () => {
    expect(htmlToText('  a \t  b  <br><br><br><br>  c  ').text).toBe('a b\n\nc');
    expect(htmlToText('a<p></p><p></p><p></p>b').text).toBe('a\n\nb');
    expect(htmlToText('a  b&nbsp;&nbsp;c').text).toBe('a b c');
    expect(htmlToText('a\r\nb\rc').text).toBe('a\nb\nc');
  });

  it('decodes the named and numeric entities', () => {
    expect(htmlToText('&amp;&lt;&gt;&quot;&#39;&apos;').text).toBe("&<>\"''");
    expect(htmlToText('&#65;&#x42;&#X43;&#x1F600;').text).toBe('ABC\u{1F600}');
    expect(htmlToText('&lt;b&gt;').text).toBe('<b>');
    expect(htmlToText('&unknown; & &amp &#;').text).toBe('&unknown; & &amp &#;');
  });

  it('turns invalid code points into U+FFFD and drops control characters', () => {
    expect(htmlToText('&#0;&#xD800;&#x110000;&#99999999999;').text).toBe('����');
    expect(htmlToText('a\u0000b\u0007c&#1;d&#127;e').text).toBe('abcde');
    expect(htmlToText('a&#9;b&#10;c').text).toBe('a b\nc');
  });

  it('cuts the input before converting, and says so', () => {
    const full = 'a'.repeat(HTML_INPUT_MAX_CHARS);
    expect(htmlToText(full)).toEqual({ text: full, cut: false });
    expect(htmlToText(`${full}b`)).toEqual({ text: full, cut: true });
    // Mostly markup: the text is short, but the input lost its tail.
    const markup = `<p>Export</p>${'<br>'.repeat(HTML_INPUT_MAX_CHARS / 4)}<p>As CSV</p>`;
    expect(htmlToText(markup)).toEqual({ text: 'Export', cut: true });
  });

  it('never cuts the input inside a surrogate pair', () => {
    const { text, cut } = htmlToText(`${'a'.repeat(HTML_INPUT_MAX_CHARS - 1)}\u{1F600}b`);
    expect(cut).toBe(true);
    // The pair straddles the cap: it goes whole, and no lone surrogate is left.
    expect(text).toBe('a'.repeat(HTML_INPUT_MAX_CHARS - 1));
    expect(text).not.toMatch(/[\uD800-\uDFFF]/);
  });

  it('stays linear on many ampersands and open angle brackets', () => {
    const started = performance.now();
    htmlToText('&'.repeat(HTML_INPUT_MAX_CHARS));
    htmlToText('<a'.repeat(HTML_INPUT_MAX_CHARS / 2));
    htmlToText('<script>'.repeat(HTML_INPUT_MAX_CHARS / 8));
    expect(performance.now() - started).toBeLessThan(500);
  });
});

describe('normalizeNewlines', () => {
  it('turns CRLF and CR into LF', () => {
    expect(normalizeNewlines('a\r\nb\rc\nd\r\n\r\n')).toBe('a\nb\nc\nd\n\n');
  });
});

describe('cutTo', () => {
  it('cuts at the limit, reports it, and never splits a surrogate pair', () => {
    expect(cutTo('abcdef', 3)).toEqual({ text: 'abc', cut: true });
    expect(cutTo('abc', 3)).toEqual({ text: 'abc', cut: false });
    expect(cutTo('abc', 10)).toEqual({ text: 'abc', cut: false });
    expect(cutTo('ab\u{1F600}cd', 3)).toEqual({ text: 'ab', cut: true });
    expect(cutTo('ab\u{1F600}cd', 4)).toEqual({ text: 'ab\u{1F600}', cut: true });
    expect(cutTo('abc', 0)).toEqual({ text: '', cut: true });
  });
});
