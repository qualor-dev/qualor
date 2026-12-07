import { Component, computed, inject, input, resource, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, ok } from '../api/api';
import type { TaskCheckResult } from '../api/types';
import { TestProtectionPanel } from './test-protection-panel';
import {
  basename,
  cardState,
  codePlace,
  descriptionLine,
  descriptionNote,
  headline,
  inRanges,
  measuredText,
  noTestRuns,
  notReadLink,
  switchOnLink,
  type TaskCheckLink,
  notReadReasonWords,
  openIn,
  rowNumber,
  stateText,
  stateWord,
  statusBadge,
  statusLabel,
} from './task-check';

type Row = TaskCheckResult['rows'][number];
type Code = Row['code'][number];

/** One cited piece of code, ready to show: its place and its excerpt with the uncovered lines marked. */
interface CodeView {
  place: string;
  lines: { number: number; text: string; uncovered: boolean }[];
}

/** What a row says when it is opened. */
interface DetailView {
  id: string;
  quote: string;
  code: CodeView[];
  tests: { name: string; path: string; line: number }[];
  /** One sentence for each range of lines no test runs. */
  untested: string[];
  hasEvidence: boolean;
  reason: string | null;
}

function codeView(code: Code): CodeView {
  const first = code.excerpt?.startLine ?? 0;
  return {
    place: codePlace(code.path, code.startLine, code.endLine),
    lines: (code.excerpt?.lines ?? []).map((text, index) => {
      const number = first + index;
      return { number, text, uncovered: inRanges(code.uncovered, number) };
    }),
  };
}

/**
 * A merge request's Task check (0.19): whether the task it links is done, one row per
 * requirement, in every state the check can be in. The text of the task and of the model renders as
 * text only. The card takes the slot of the test protection panel and shows that panel in its
 * foot; where there is nothing to say about the task (Task check is off, the merge request is
 * closed or inactive, the read failed) it shows the panel alone, and while the first read loads,
 * nothing.
 */
@Component({
  selector: 'q-task-check-card',
  imports: [RouterLink, TestProtectionPanel],
  templateUrl: './task-check-card.html',
  styleUrl: './task-check-card.css',
})
export class TaskCheckCard {
  private readonly api = inject(Api);
  readonly projectId = input.required<string>();
  readonly branchId = input.required<string>();
  /** The analysis the page shows. */
  readonly analysisId = input.required<string>();

  private readonly read = resource({
    params: () => ({ id: this.analysisId() }),
    // openapi-fetch widens the answer's [start, end] pairs to number[]: the answer is the schema's.
    loader: async ({ params }) =>
      (await ok(
        this.api.client.GET('/api/v0/analyses/{id}/task-check', { params: { path: params } }),
      )) as TaskCheckResult,
  });

  /** The answer, once the first read has come. */
  protected readonly answer = computed<TaskCheckResult | null>(() =>
    this.read.hasValue() ? this.read.value() : null,
  );
  /** The test protection panel alone: the check has nothing to say, or its read failed. Nothing shows while the first read loads. */
  protected readonly panelAlone = computed(() => {
    const a = this.answer();
    return a === null ? this.read.error() !== undefined : cardState(a) === 'hidden';
  });
  protected readonly isDone = computed(() => this.state() === 'done');
  protected readonly state = computed(() => {
    const a = this.answer();
    return a === null ? 'hidden' : cardState(a);
  });
  protected readonly title = computed(() => stateWord(this.state()));
  protected readonly sentence = computed(() => {
    const a = this.answer();
    return a === null ? '' : stateText(a, this.state());
  });
  /** Where the state sends the person: its setting, or the GitHub App's documentation. */
  private readonly action = computed<TaskCheckLink | null>(() => {
    const a = this.answer();
    if (a === null) return null;
    if (this.state() === 'off') return switchOnLink();
    return this.state() === 'not_read' ? notReadLink(a) : null;
  });
  protected readonly routeLink = computed(() => {
    const link = this.action();
    return link?.kind === 'route' ? link : null;
  });
  protected readonly externalLink = computed(() => {
    const link = this.action();
    return link?.kind === 'external' ? link : null;
  });
  protected readonly notReadKey = computed(() => {
    const a = this.answer();
    return a !== null && this.state() === 'not_read' ? (a.notRead[0]?.key ?? null) : null;
  });
  protected readonly head = computed(() => {
    const a = this.answer();
    return a === null ? null : headline(a);
  });
  protected readonly commit = computed(() => this.answer()?.commit?.slice(0, 8) ?? null);
  protected readonly tasks = computed(() =>
    (this.answer()?.tasks ?? []).map((task) => ({
      ...task,
      // The server drops other schemes; a link here is http or https whatever arrives.
      url: task.url !== null && /^https?:\/\//i.test(task.url) ? task.url : null,
      open: openIn(task.source),
    })),
  );
  protected readonly description = computed(() => {
    const a = this.answer();
    return a !== null && a.subject === 'description'
      ? { line: descriptionLine(a), note: descriptionNote(a) }
      : null;
  });
  protected readonly edited = computed(() => this.answer()?.tasks.some((t) => t.edited) ?? false);
  /** The "Not read" note's list: each key with its reason words. */
  protected readonly notRead = computed(() =>
    (this.answer()?.notRead ?? [])
      .map((n) => `${n.key} (${notReadReasonWords(n.reason)})`)
      .join(', '),
  );

  protected readonly rows = computed(() => {
    const a = this.answer();
    return (a?.rows ?? []).map((row) => ({
      row,
      number: rowNumber(row.id),
      label: statusLabel(row.status),
      badge: statusBadge(row.status),
      code: row.code[0] ?? null,
      test: row.tests[0] ?? null,
      measured: measuredText(row, a?.coverageKnown ?? false),
    }));
  });

  private readonly open = signal<ReadonlySet<string>>(new Set());
  protected isOpen(id: string): boolean {
    return this.open().has(id);
  }
  protected toggle(id: string): void {
    this.open.update((open) => {
      const next = new Set(open);
      if (!next.delete(id)) next.add(id);
      return next;
    });
  }
  protected detailsId(id: string): string {
    return `task-check-details-${id}`;
  }

  /** What an open row shows below it. */
  protected detail(row: Row): DetailView {
    const code = row.code.map(codeView);
    const untested = row.code.flatMap((c) =>
      c.uncovered.map(([start, end]) => noTestRuns(start, end)),
    );
    return {
      id: row.id,
      quote: row.quote,
      code,
      tests: row.tests,
      untested,
      hasEvidence: row.code.length > 0 || row.tests.length > 0,
      reason: row.reason,
    };
  }
  protected readonly basename = basename;
}
