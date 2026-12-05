import { DOCUMENT } from '@angular/common';
import {
  Component,
  computed,
  DestroyRef,
  type ElementRef,
  effect,
  inject,
  input,
  LOCALE_ID,
  resource,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, ok } from '../api/api';
import { fieldErrors, isRetryable, problemMessage } from '../api/errors';
import type { ResponseBody } from '../api/types';
import { LabelPipe } from '../i18n/label.pipe';
import { label } from '../i18n/labels';
import { can } from '../auth/permissions';
import { BoardsLinkView } from '../boards/boards-link';
import { BoardsProjectState, findingTracker } from '../boards/boards-project';
import { FixLinkView } from '../fixes/fix-link';
import { FixProjectState } from '../fixes/fix-project';
import { type FixTarget, fixPending } from '../fixes/fix-request';
import { JiraLinkView } from '../jira/jira-link';
import { JiraProjectState } from '../jira/jira-project';
import { refreshWhilePending } from '../jira/refresh';
import { branchView, findBranch, notFound } from '../project/branches';
import { codeFileLink } from '../project/code-links';
import { CurrentProject } from '../project/current-project';
import { type Reason, VEX_REASONS } from '../project/vulnerabilities/vex-reasons';
import { DateTimePipe, formatDateTime } from '../shared/date-time.pipe';
import { inputValue } from '../shared/forms';
import { Icon } from '../shared/icon';
import { isUuid } from '../shared/ids';
import { KeysetList } from '../shared/keyset';
import { safeHelpUri } from '../shared/links';
import { RetryOffer } from '../shared/retry';
import { AiPanel } from './ai-panel';
import { TEST_PROTECTION_ENGINE } from './test-protection';
import { SEVERITIES } from './issue-filters';
import { openInVsCodeLink } from './open-in-editor';
import { readRelatedLocations, type RelatedLocation } from './related-locations';
import {
  allowedTargets,
  COMMENT_MAX_LENGTH,
  needsComment,
  type TransitionTarget,
} from './transitions';

export type IssueDetail = ResponseBody<'/api/v0/issues/{id}', 'get'>;
type ChangelogEntry = ResponseBody<'/api/v0/issues/{id}/changelog', 'get'>['items'][number];
type Decision = NonNullable<NonNullable<IssueDetail['vulnerability']>['decision']>;
type Severity = IssueDetail['severity'];

interface Snippet {
  startLine: number;
  lines: string[];
}

/** llm.md §7: with an AI triage suggestion, the comment's own part is at most this long. */
const SUGGESTION_COMMENT_MAX_LENGTH = 1700;

/** An oldest-first history is walked to its end after a change, for at most this many pages. */
const CHANGELOG_PAGES = 20;

/** The snippet the report carried (report-format.md §7), read defensively: the API types it open. */
export function readSnippet(raw: unknown): Snippet | null {
  const s = raw as Partial<Snippet> | null;
  if (typeof s !== 'object' || s === null || typeof s.startLine !== 'number') return null;
  if (!Array.isArray(s.lines) || !s.lines.every((l) => typeof l === 'string')) return null;
  return { startLine: s.startLine, lines: s.lines };
}

/**
 * One issue, in two columns (spec §7.4): its message, snippet, AI panel, rule and changelog on
 * the left; its details (the branch's title looked up by id) and the status change and severity
 * override on the right. Rule descriptions are Markdown from analyzers; they are shown as plain
 * text (plan 1F ruling Y5), never rendered as HTML.
 *
 * - The history is oldest first; after a change it is loaded to its end, so the new entry (the
 *   server logs transitions and severity overrides) shows at the bottom.
 * - The route reuses this component when only `:issueId` changes: every piece of per-issue state
 *   is reset then, and an answer for the previous issue is ignored.
 * - After a change, focus moves to the "Change" heading and the result is announced in a live
 *   region, since the button used may be gone.
 * - A 503 `CONCURRENCY_CONFLICT` offers to send the same change again once `Retry-After` passed.
 * - An id that is not a UUID is "not found" without asking the server.
 * - The aside's "Jira" card shows the issue's Jira link; while it is pending, the issue is read
 *   again every 3 s, at most 40 times (R22). An issue with an Azure Boards link, or of a project
 *   mapped to Boards, shows the "Azure Boards" card in its place (one tracker per finding), read
 *   again the same way while its work item is pending. An issue with neither link shows neither
 *   card until the project's Boards state is read (or failed to be). A link that failed before its
 *   issue or work item was made counts as none (`findingTracker`).
 * - A Trivy issue of main also gets a "Fix MR" card after it: the fix MR of its package, read
 *   again the same way while it waits, is prepared or is rebuilt.
 */
@Component({
  selector: 'q-issue-page',
  imports: [
    AiPanel,
    BoardsLinkView,
    DateTimePipe,
    FixLinkView,
    Icon,
    JiraLinkView,
    LabelPipe,
    RouterLink,
  ],
  templateUrl: './issue.page.html',
  styleUrl: './issue.page.css',
  // The project's Jira, Boards and fix MR state is read afresh for each visit (settings may have
  // been saved since).
  providers: [JiraProjectState, BoardsProjectState, FixProjectState],
})
export class IssuePage {
  private readonly api = inject(Api);
  private readonly document = inject(DOCUMENT);
  private readonly project = inject(CurrentProject);
  private readonly locale = inject(LOCALE_ID);
  private readonly boards = inject(BoardsProjectState);
  readonly projectId = input.required<string>();
  readonly issueId = input.required<string>();

  /**
   * What the caller's role allows on this project (rbac-audit.md §17): status changes and the
   * severity (`issue.triage`), and the AI requests (`ai.use`). Hidden, not refused with 403, while
   * the project has not said so.
   */
  protected readonly testProtection = TEST_PROTECTION_ENGINE;
  protected readonly canTriage = computed(() =>
    this.project.canChange(this.projectId(), 'issue.triage'),
  );
  protected readonly canAsk = computed(() => this.project.canChange(this.projectId(), 'ai.use'));
  /** The project has loaded and the caller's role does not allow triage (a viewer). */
  protected readonly readOnlyRole = computed(() => {
    const permissions = this.project.permissions(this.projectId());
    return permissions !== undefined && !can(permissions, 'issue.triage');
  });

  /** The card the issue shows: Jira, Azure Boards or, while that is not known yet, neither. */
  protected trackerOf(issue: IssueDetail): 'jira' | 'boards' | null {
    return findingTracker(issue, this.boards.of(this.projectId())());
  }

  /** The project's key, when it is loaded: with a file path, it lets the issue open in VS Code. */
  protected readonly projectKey = computed(() => this.project.current()?.key ?? null);

  /** Hands the issue to the VS Code extension (a `vscode:` link is not bound to an `href`, which Angular would block). */
  protected openInVsCode(i: IssueDetail, projectKey: string): void {
    if (!i.path) return;
    const location = this.document.location;
    location.assign(
      openInVsCodeLink({
        server: location.origin,
        projectKey,
        path: i.path,
        line: i.startLine ?? 1,
        issueId: i.id,
      }),
    );
  }

  /** The directory (with its last slash) and the file name, so the name can stay whole. */
  protected splitPath(path: string): { dir: string; base: string } {
    const cut = path.lastIndexOf('/') + 1;
    return { dir: path.slice(0, cut), base: path.slice(cut) };
  }

  protected readonly validId = computed(() => isUuid(this.issueId()));
  protected readonly issue = resource({
    params: () => (this.validId() ? this.issueId() : undefined),
    loader: ({ params }) =>
      ok(this.api.client.GET('/api/v0/issues/{id}', { params: { path: { id: params } } })),
  });
  /** The issue, or null while loading or after an error (`value()` throws in the error state). */
  protected readonly current = computed(() => (this.issue.hasValue() ? this.issue.value() : null));
  /**
   * The Fix card's package: a Trivy issue of main that has a fix or may get one, with the
   * ecosystem the server names (empty only when it names none: the card then shows the fix but
   * offers no new one).
   */
  protected readonly fixTarget = computed<FixTarget | null>(() => {
    const i = this.current();
    if (!i?.vulnerability || (i.fix === null && !i.fixable)) return null;
    return { ecosystem: i.fixEcosystem ?? '', packageName: i.vulnerability.packageName };
  });
  protected readonly loadError = computed(() => {
    if (!this.validId()) return problemMessage(notFound());
    const error = this.issue.error();
    return error ? problemMessage(error) : null;
  });
  protected readonly changelog = new KeysetList<ChangelogEntry, string>((id, cursor) =>
    ok(
      this.api.client.GET('/api/v0/issues/{id}/changelog', {
        params: { path: { id }, query: { limit: 100, ...(cursor ? { cursor } : {}) } },
      }),
    ),
  );

  /** The issue's branch id: a string, so a changed issue of the same branch asks nothing again. */
  private readonly branchId = computed(() => this.current()?.branchId);
  /** The issue's branch, for the details; a failed lookup leaves the row out. */
  protected readonly branch = resource({
    params: () => {
      const branchId = this.branchId();
      return branchId ? { projectId: this.projectId(), branchId } : undefined;
    },
    loader: async ({ params }) =>
      branchView(await findBranch(this.api, params.projectId, params.branchId)),
  });
  protected readonly branchTitle = computed(() =>
    this.branch.hasValue() ? this.branch.value().title : null,
  );

  protected readonly snippet = computed(() => readSnippet(this.current()?.snippet));
  protected readonly related = computed(() =>
    readRelatedLocations(this.current()?.secondaryLocations),
  );
  protected readonly relatedExpanded = signal(false);
  protected readonly relatedShown = computed(() =>
    this.relatedExpanded() ? this.related() : this.related().slice(0, 5),
  );
  /** Snippet line → step numbers (1-based) of related locations in the primary file. */
  protected readonly relatedMarks = computed(() => {
    const issue = this.current();
    const marks = new Map<number, number[]>();
    this.related().forEach((l, index) => {
      if (l.path !== issue?.path) return;
      marks.set(l.startLine, [...(marks.get(l.startLine) ?? []), index + 1]);
    });
    return marks;
  });
  protected readonly relatedFallback = $localize`:@@issue.related.none:Related location`;
  protected readonly codeFileLink = codeFileLink;
  protected relatedRange(l: RelatedLocation): string {
    return l.endLine && l.endLine !== l.startLine
      ? `${l.path}:${l.startLine}–${l.endLine}`
      : `${l.path}:${l.startLine}`;
  }
  protected readonly helpUri = computed(() => safeHelpUri(this.current()?.rule.helpUri));
  protected readonly targets = computed(() => allowedTargets(this.current()?.status ?? ''));
  protected readonly comment = signal('');
  /**
   * The AI triage suggestion the person chose to act on (llm.md §7): sent with a false-positive
   * transition only, so the changelog records that it was shown; the decision stays theirs.
   */
  protected readonly suggestionId = signal<string | null>(null);
  /** The VEX reason for a Trivy issue that writes the project decision (`''` = none chosen). */
  private readonly pickedReason = signal<Reason | '' | null>(null);
  /** The picked reason, else the project decision's (`''` = none). */
  protected readonly reason = computed<Reason | ''>(
    () => this.pickedReason() ?? this.current()?.vulnerability?.decision?.reason ?? '',
  );
  protected readonly reasonError = signal<string | null>(null);
  protected readonly reasons = VEX_REASONS;
  protected readonly writesDecision = computed(
    () => this.current()?.vulnerability?.writesDecision === true,
  );
  protected readonly severity = signal<Severity | null>(null);
  /** Setting the current severity again logs nothing (api.md), so it is not offered. */
  protected readonly severityChanged = computed(() => {
    const chosen = this.severity();
    return chosen !== null && chosen !== this.current()?.severity;
  });
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);
  /** The last change's result, for the live region. */
  protected readonly announcement = signal<string | null>(null);
  /** The change a 503 refused, to send again as it was. */
  protected readonly retryOffer = new RetryOffer<() => Promise<void>>();
  /** Incremented per issue and per change: an answer for an older one is ignored. */
  private generation = 0;
  private readonly actionsHeading = viewChild<ElementRef<HTMLElement>>('actionsHeading');
  private readonly reasonField = viewChild<ElementRef<HTMLSelectElement>>('reasonField');
  private readonly commentField = viewChild<ElementRef<HTMLTextAreaElement>>('commentField');

  protected readonly severities = SEVERITIES;
  protected readonly commentMax = computed(() =>
    this.suggestionId() ? SUGGESTION_COMMENT_MAX_LENGTH : COMMENT_MAX_LENGTH,
  );
  protected readonly needsComment = needsComment;
  protected readonly inputValue = inputValue;

  constructor() {
    // The band names the merge request the issue is on, as on its overview, and the Issues tab
    // counts that branch's issues.
    effect(() => {
      const branch = this.branch.hasValue() ? this.branch.value() : null;
      this.project.showBranch(branch && !branch.isMain ? branch : null);
    });
    inject(DestroyRef).onDestroy(() => this.project.showBranch(null));
    effect(() => {
      // A malformed issue id asks the server nothing, the project included.
      if (this.validId()) this.project.use(this.projectId());
    });
    effect(() => {
      const id = this.issueId();
      const valid = this.validId();
      untracked(() => {
        this.generation++;
        this.comment.set('');
        this.suggestionId.set(null);
        this.severity.set(null);
        this.pickedReason.set(null);
        this.reasonError.set(null);
        this.error.set(null);
        this.announcement.set(null);
        this.busy.set(false);
        this.relatedExpanded.set(false);
        this.retryOffer.clear();
        if (valid) void this.changelog.reset(id);
      });
    });
    inject(DestroyRef).onDestroy(() => this.retryOffer.clear());
    refreshWhilePending(
      () =>
        this.current()?.jira?.state === 'pending' ||
        this.current()?.boards?.state === 'pending' ||
        fixPending(this.current()?.fix),
      () => this.issue.reload(),
      inject(DestroyRef),
    );
  }

  protected changeText(entry: ChangelogEntry): string {
    if (entry.field === 'comment') return '';
    const kind = entry.field === 'status' ? 'status' : 'severity';
    const field =
      entry.field === 'status'
        ? $localize`:@@issue.changelog.status:Status`
        : $localize`:@@issue.changelog.severity:Severity`;
    return `${field}: ${label(kind, entry.oldValue)} → ${label(kind, entry.newValue)}`;
  }

  /**
   * The AI panel's "Mark as false positive…": the person's own transition form, with an empty
   * comment for them to write, ready to send the suggestion's id with the false-positive change.
   * Nothing changes until they press "False positive".
   */
  protected openFalsePositive(suggestionId: string): void {
    this.suggestionId.set(suggestionId);
    this.comment.set('');
    const field = this.commentField()?.nativeElement;
    if (field) {
      field.value = '';
      field.focus();
    }
  }

  protected dropSuggestion(): void {
    this.suggestionId.set(null);
    this.commentField()?.nativeElement.focus();
  }

  protected scopeWord(scope: 'project' | 'branch'): string {
    return scope === 'branch'
      ? $localize`:@@issue.decision.branch:Branch decision`
      : $localize`:@@issue.decision.project:Project decision`;
  }

  /**
   * The decision under the Reason field as one sentence, so a translation can order its parts:
   * the scope and status, for Not affected the reason, then who decided and when.
   */
  protected decisionLine(d: Decision): string {
    const scope = this.scopeWord(d.scope);
    const status = label('decisionStatus', d.status);
    const date = formatDateTime(d.decidedAt, this.locale);
    const name = d.decidedBy?.name;
    if (d.status === 'false_positive') {
      const reason = d.reason
        ? label('vexReason', d.reason)
        : $localize`:@@issue.decision.noReason:Reason not given`;
      return name === undefined
        ? $localize`:@@issue.decision.line.reason:${scope}:scope:: ${status}:status: · ${reason}:reason: · ${date}:date:`
        : $localize`:@@issue.decision.line.reasonBy:${scope}:scope:: ${status}:status: · ${reason}:reason: · ${name}:name:, ${date}:date:`;
    }
    return name === undefined
      ? $localize`:@@issue.decision.line:${scope}:scope:: ${status}:status: · ${date}:date:`
      : $localize`:@@issue.decision.line.by:${scope}:scope:: ${status}:status: · ${name}:name:, ${date}:date:`;
  }

  protected setReason(event: Event): void {
    const value = inputValue(event);
    this.pickedReason.set(VEX_REASONS.find((r) => r === value) ?? '');
    this.reasonError.set(null);
  }

  protected async transition(to: TransitionTarget): Promise<void> {
    const id = this.issueId();
    const comment = this.comment().trim();
    if (this.busy() || (needsComment(to) && !comment)) return;
    const reason = to === 'false_positive' && this.writesDecision() ? this.reason() : '';
    if (to === 'false_positive' && this.writesDecision() && reason === '') {
      this.showReasonRequired();
      return;
    }
    this.reasonError.set(null);
    // The suggestion goes with the false-positive change only. It is dropped once a change
    // succeeds (another status included); a refused change keeps it for the next attempt.
    const suggestionId = to === 'false_positive' ? this.suggestionId() : null;
    await this.change(
      id,
      () =>
        ok(
          this.api.client.POST('/api/v0/issues/{id}/transition', {
            params: { path: { id } },
            body: {
              to,
              ...(comment ? { comment } : {}),
              ...(suggestionId ? { suggestionId } : {}),
              ...(reason ? { reason } : {}),
            },
          }),
        ),
      (updated) =>
        $localize`:@@issue.changed.status:Status changed to ${label('status', updated.status)}:status:.`,
      () => this.suggestionId.set(null),
    );
  }

  private showReasonRequired(): void {
    this.reasonError.set($localize`:@@issue.reason.required:Select a reason.`);
    this.reasonField()?.nativeElement.focus();
  }

  protected setSeverity(event: Event): void {
    this.severity.set(inputValue(event) as Severity);
  }

  protected async saveSeverity(event: Event): Promise<void> {
    event.preventDefault();
    const id = this.issueId();
    const severity = this.severity();
    if (!severity || !this.severityChanged() || this.busy()) return;
    await this.change(
      id,
      () =>
        ok(
          this.api.client.PATCH('/api/v0/issues/{id}', {
            params: { path: { id } },
            body: { severity },
          }),
        ),
      (updated) =>
        $localize`:@@issue.changed.severity:Severity set to ${label('severity', updated.severity)}:severity:.`,
    );
  }

  protected async retry(): Promise<void> {
    if (this.busy()) return;
    const action = this.retryOffer.take();
    if (action) await action();
  }

  /**
   * Sends one change for issue `id`; its answer is dropped when another issue or change followed.
   * `done` runs once it succeeded (a retry of a refused change included).
   */
  private async change(
    id: string,
    request: () => Promise<IssueDetail>,
    announce: (updated: IssueDetail) => string,
    done?: () => void,
  ): Promise<void> {
    const generation = ++this.generation;
    const current = () => generation === this.generation && this.issueId() === id;
    this.busy.set(true);
    this.error.set(null);
    this.announcement.set(null);
    this.retryOffer.clear();
    try {
      const updated = await request();
      if (!current()) return;
      this.issue.set(updated);
      done?.();
      this.comment.set('');
      this.announcement.set(announce(updated));
      await this.changelog.reloadToEnd(CHANGELOG_PAGES);
      if (current()) this.actionsHeading()?.nativeElement.focus();
    } catch (err) {
      if (!current()) return;
      if (fieldErrors(err)['body.reason'] !== undefined) {
        this.showReasonRequired();
        return;
      }
      this.error.set(problemMessage(err));
      if (isRetryable(err)) {
        this.retryOffer.offer(() => this.change(id, request, announce, done), err.retryAfter);
      }
      const active = this.document.activeElement;
      if (active === null || active === this.document.body) {
        this.actionsHeading()?.nativeElement.focus();
      }
    } finally {
      if (current()) this.busy.set(false);
    }
  }
}
