import { NgTemplateOutlet } from '@angular/common';
import {
  Component,
  DestroyRef,
  InjectionToken,
  computed,
  effect,
  inject,
  input,
  resource,
  signal,
  untracked,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api } from '../api/api';
import { ApiError, isProblem, problemMessage } from '../api/errors';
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
  limitedText,
  measuredText,
  noTestRuns,
  notReadLink,
  switchOnLink,
  type TaskCheckLink,
  notReadReasonWords,
  openIn,
  pollCappedText,
  pollFailedText,
  rowNumber,
  stateText,
  stateWord,
  statusBadge,
  statusLabel,
} from './task-check';

type Row = TaskCheckResult['rows'][number];
type Code = Row['code'][number];

/** How often a running check is read again, in ms (R7); a server's `retry-after` may ask for longer. */
export const TASK_CHECK_POLL_INTERVAL = new InjectionToken<number>('TASK_CHECK_POLL_INTERVAL', {
  factory: () => 5000,
});
/** The most polls one running check gets. */
export const TASK_CHECK_MAX_POLLS = 120;
/** Failed polls in a row after which the card stops and says so. */
export const TASK_CHECK_POLL_FAILURES = 4;

const ANSWER_PATH = '/api/v0/analyses/{id}/task-check';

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
 * nothing. A person who may press "Check again" finds it where the state allows it (U30). While
 * the check runs the card reads it again, and stops when it is done, when the page is left, after
 * the most polls (and then says so), or after four failed polls in a row (R7); nothing else on the
 * page polls.
 */
@Component({
  selector: 'q-task-check-card',
  imports: [NgTemplateOutlet, RouterLink, TestProtectionPanel],
  templateUrl: './task-check-card.html',
  styleUrl: './task-check-card.css',
})
export class TaskCheckCard {
  private readonly api = inject(Api);
  readonly projectId = input.required<string>();
  readonly branchId = input.required<string>();
  /** The analysis the page shows. */
  readonly analysisId = input.required<string>();

  private readonly interval = inject(TASK_CHECK_POLL_INTERVAL);
  /** How long the server asked to wait before the next read, in ms; 0 when it did not. */
  private asked = 0;
  private destroyed = false;
  /** Counts presses and input changes; a press frees the button only while it is the latest. */
  private presses = 0;
  /** The status the card showed last, to see a check settle. */
  private lastStatus: TaskCheckResult['status'] | null = null;
  /** Polls made for the check that runs, and the failed ones in a row. */
  private readonly polled = signal(0);
  private readonly failures = signal(0);

  private readonly read = resource({
    params: () => ({ id: this.analysisId() }),
    loader: async ({ params }) => {
      const answer = await this.fetchAnswer(params.id);
      this.polled.set(0);
      this.failures.set(0);
      return answer;
    },
  });

  /** One read of the answer; a refusal throws, and the server's `retry-after` is kept for the next. */
  private async fetchAnswer(id: string): Promise<TaskCheckResult> {
    const { data, error, response } = await this.api.client.GET(ANSWER_PATH, {
      params: { path: { id } },
    });
    if (!response.ok) {
      throw new ApiError(
        response.status,
        isProblem(error) ? error : null,
        response.headers.get('retry-after'),
      );
    }
    const seconds = Number(response.headers.get('retry-after'));
    this.asked = Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : 0;
    // openapi-fetch widens the answer's [start, end] pairs to number[]: the answer is the schema's.
    return data as TaskCheckResult;
  }

  /** The answer, once the first read has come. */
  protected readonly answer = computed<TaskCheckResult | null>(() =>
    this.read.hasValue() ? this.read.value() : null,
  );
  /** The test protection panel alone: the check has nothing to say, or its read failed. Nothing shows while the first read loads. */
  protected readonly panelAlone = computed(() => {
    const a = this.answer();
    return a === null ? this.read.error() !== undefined : cardState(a) === 'hidden';
  });
  private readonly status = computed(() => this.answer()?.status ?? null);
  /** Reading the running check has failed too often in a row: the card stopped, and says so. */
  protected readonly pollFailed = computed(() => this.failures() >= TASK_CHECK_POLL_FAILURES);
  protected readonly pollFailedText = pollFailedText;
  /** The card polled as often as it may and the check still runs: it stopped, and says so (U39). */
  protected readonly pollCapped = computed(
    () =>
      !this.pollFailed() && this.status() === 'pending' && this.polled() >= TASK_CHECK_MAX_POLLS,
  );
  protected readonly pollCappedText = pollCappedText;
  protected readonly isDone = computed(() => this.state() === 'done');
  /** U30: where the person may press it, in a card that shows, while no check runs. */
  protected readonly canCheckAgain = computed(() => {
    const a = this.answer();
    return a !== null && a.canCheckAgain && a.status !== 'pending' && this.state() !== 'hidden';
  });
  protected readonly pressing = signal(false);
  /** Why the last press did nothing; it shows where the button is. */
  protected readonly message = signal<string | null>(null);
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
    if (this.state() === 'off' || this.state() === 'paused') return switchOnLink(a);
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

  /** The no-coverage notice is about measured tests, so it needs a row that names one. */
  protected readonly namesTest = computed(() => this.rows().some((r) => r.test !== null));

  constructor() {
    inject(DestroyRef).onDestroy(() => (this.destroyed = true));
    // A press's message belongs to the analysis it was made on (U40), and so does its hold on the
    // button (U45): the old press no longer frees or holds the new card.
    effect(() => {
      this.branchId();
      this.analysisId();
      untracked(() => {
        this.presses += 1;
        this.pressing.set(false);
        this.message.set(null);
      });
    });
    // U44: a message of a press (the check already ran) is stale once the check settles.
    effect(() => {
      const status = this.status();
      if (status === null) return;
      untracked(() => {
        if (this.lastStatus === 'pending' && status !== 'pending') this.message.set(null);
        this.lastStatus = status;
      });
    });
    // R7: while the check runs, read it again after the interval or the server's retry-after, the
    // longer. Each finished poll schedules the next; the timer goes with the card.
    effect((onCleanup) => {
      const polls = this.polled();
      if (this.status() !== 'pending' || this.pollFailed() || polls >= TASK_CHECK_MAX_POLLS) return;
      const timer = setTimeout(() => void this.poll(), Math.max(this.interval, this.asked));
      onCleanup(() => clearTimeout(timer));
    });
  }

  private async poll(): Promise<void> {
    const id = this.analysisId();
    let failed = false;
    let answer: TaskCheckResult | null = null;
    try {
      answer = await this.fetchAnswer(id);
    } catch {
      failed = true;
    }
    if (this.destroyed || id !== this.analysisId()) return;
    if (answer !== null) this.read.set(answer);
    this.failures.update((n) => (failed ? n + 1 : 0));
    this.polled.update((n) => n + 1);
  }

  /** "Check again": the 202 answer takes the card's place, as Running, and polling follows. */
  protected async checkAgain(): Promise<void> {
    const before = this.answer();
    if (this.pressing() || before === null) return;
    // The answer of this press belongs to the branch and analysis it was pressed for (U40).
    const branch = this.branchId();
    const analysis = this.analysisId();
    const moved = () =>
      this.destroyed || branch !== this.branchId() || analysis !== this.analysisId();
    this.presses += 1;
    const mine = this.presses;
    this.pressing.set(true);
    this.message.set(null);
    try {
      const { data, error, response } = await this.api.client.POST(
        '/api/v0/branches/{id}/task-check',
        {
          params: { path: { id: this.branchId() } },
          body: {},
        },
      );
      if (!response.ok) {
        throw new ApiError(
          response.status,
          isProblem(error) ? error : null,
          response.headers.get('retry-after'),
        );
      }
      if (moved()) return;
      this.asked = 0;
      this.polled.set(0);
      this.failures.set(0);
      this.read.set(data as TaskCheckResult);
    } catch (err) {
      if (!moved()) {
        this.message.set(this.pressError(err, before));
        // The check already runs: read it, so the card shows Running and polls (U40).
        if (err instanceof ApiError && err.code === 'TASK_CHECK_RUNNING') this.read.reload();
      }
    } finally {
      if (mine === this.presses) this.pressing.set(false);
    }
  }

  /** The 429 says when to try again; any other refusal says what the server's problem titled it. */
  private pressError(err: unknown, a: TaskCheckResult): string {
    if (err instanceof ApiError) {
      if (err.status === 429) return limitedText(a, err.retryAfter);
      if (err.problem?.title) return err.problem.title;
    }
    return problemMessage(err);
  }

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
      reason: row.reason,
    };
  }
  protected readonly basename = basename;
}
