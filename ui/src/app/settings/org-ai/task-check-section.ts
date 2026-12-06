import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  Injector,
  input,
  LOCALE_ID,
  output,
  signal,
  untracked,
  viewChild,
  type ElementRef,
} from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { Api, ok } from '../../api/api';
import { ApiError, problemMessage } from '../../api/errors';
import { closeModal, openAfterRender } from '../../shared/dialog';
import { inputValue, isChecked } from '../../shared/forms';
import { Icon } from '../../shared/icon';
import { formatWhole } from '../../shared/numbers';
import type { IconName } from '../../shared/icons';
import { type StatusTone, TONE_CHIPS } from '../../shared/status-list';
import {
  aiReviewRefusal,
  type AiReviewProvider,
  type OrgAiReview,
  type TaskCheckBody,
  type TaskCheckJiraProject,
} from '../ai-review';

/** A Jira project as the picker lists it: its name is shown, never sent. */
interface PickerItem extends TaskCheckJiraProject {
  name: string | null;
}

/** What the switch-on dialog shows: the provider and notice as they were read. */
interface Asked extends AiReviewProvider {
  notice: string;
  changed: boolean;
}

/** One line of "Where tasks come from": its state as a chip, and what it reads. */
interface SourceRow {
  key: string;
  name: string;
  badge: string;
  icon: IconName;
  state: string;
  text: string;
}

/** Which dialog is open: the switch-on question, or the Jira projects alone. */
type Mode = 'on' | 'jira';

/**
 * `q-task-check-section` (Task check design §7): Settings → AI's section for Task check, which
 * reads the task linked to a merge request and sends its title and description to the AI provider
 * with the AI review. It shows the saved settings only, as `review` carries them, and every
 * change is one `PUT …/ai/review/task-check` whose answer goes up through `changed`.
 *
 * - Task check runs on top of AI review: while the saved review is not on, there is no Switch on,
 *   Confirm or Change. A Task check stored on, paused meanwhile, still offers Switch off (S26).
 * - Switching on (or confirming again after the provider changed) opens a dialog with the notice
 *   word for word; its Confirm sends the provider shown as the acknowledgement. The same 409s as
 *   AI review's (consent required, provider changed) read the settings again and ask again.
 * - While Jira is connected the dialog, and Change, list its projects to tick: Jira tasks are read
 *   only from the ticked ones. A list never chosen starts as the projects the organisation's
 *   Qualor projects are mapped to.
 */
@Component({
  selector: 'q-task-check-section',
  imports: [Icon, NgTemplateOutlet],
  templateUrl: './task-check-section.html',
  styleUrl: './task-check-section.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class TaskCheckSection {
  private readonly api = inject(Api);
  private readonly injector = inject(Injector);
  private readonly locale = inject(LOCALE_ID);

  readonly organizationId = input.required<string>();
  readonly organizationName = input.required<string>();
  /** The saved `GET /ai/review` answer, never unsaved edits. */
  readonly review = input.required<OrgAiReview>();
  /** The projects AI review runs for (those it can review); null until the page knows them. */
  readonly coveredProjects = input.required<number | null>();
  /** The answer of a successful `PUT`, or of a settings read after a refusal. */
  readonly changed = output<OrgAiReview>();

  protected readonly texts = {
    title: $localize`:@@taskCheck.title:Task check`,
    searchLabel: $localize`:@@taskCheck.jira.search:Search Jira projects`,
  };

  protected readonly mode = signal<Mode | null>(null);
  protected readonly asked = signal<Asked | null>(null);
  protected readonly busy = signal(false);
  /** Why the last change failed, under the head; gone with the next attempt. */
  protected readonly error = signal<string | null>(null);

  /** The Jira picker: what was searched, what it found, and what is ticked (in ticking order). */
  protected readonly query = signal('');
  protected readonly found = signal<readonly PickerItem[]>([]);
  protected readonly pickerLoading = signal(false);
  protected readonly pickerError = signal<string | null>(null);
  protected readonly ticked = signal<readonly PickerItem[]>([]);
  /** Counts the picker's reads: an answer for an earlier one is dropped. */
  private pickerReads = 0;
  /** A list never chosen starts as the mapped projects: ticked with the first answer that is in. */
  private preTick = false;
  /** Counts the organisations read: an answer for an earlier one is dropped. */
  private generation = 0;

  private readonly dialog = viewChild<ElementRef<HTMLDialogElement>>('dialog');

  protected readonly taskCheck = computed(() => this.review().taskCheck);
  protected readonly host = computed(() => this.review().provider?.host ?? '');
  /** Task check runs on top of AI review: only Switch off while the saved review is off. */
  protected readonly reviewOn = computed(() => this.review().enabled);
  protected readonly jira = computed(
    () => this.taskCheck().sources.find((source) => source.kind === 'jira') ?? null,
  );
  protected readonly jiraConnected = computed(() => this.jira()?.state === 'ready');
  /** Stored on, with a consent that does not name the provider now: paused until confirmed. */
  protected readonly confirmPending = computed(() => {
    const taskCheck = this.taskCheck();
    return this.reviewOn() && taskCheck.enabled && !taskCheck.consentCurrent;
  });
  /** The switch-on dialog's button: switching on, or confirming again; only with a notice. */
  protected readonly onLabel = computed(() => {
    if (!this.reviewOn() || this.taskCheck().notice === null) return null;
    if (this.confirmPending()) return $localize`:@@taskCheck.action.confirm:Confirm`;
    return this.taskCheck().enabled ? null : $localize`:@@taskCheck.action.switchOn:Switch on`;
  });
  protected readonly chip = computed(() => {
    const taskCheck = this.taskCheck();
    if (!taskCheck.enabled) {
      return { ...TONE_CHIPS.off, state: $localize`:@@taskCheck.state.off:Off` };
    }
    return taskCheck.active
      ? { ...TONE_CHIPS.ok, state: $localize`:@@taskCheck.state.on:On` }
      : { ...TONE_CHIPS.attention, state: $localize`:@@taskCheck.state.paused:Paused` };
  });
  /** "It runs for the N projects AI review covers", with N grouped as the locale writes it. */
  protected readonly covered = computed(() => {
    const count = this.coveredProjects();
    return count === null ? null : { count, text: formatWhole(count, this.locale) };
  });
  /** The Jira projects tasks are read from, as keys; null while none is chosen. */
  protected readonly jiraKeys = computed(() => {
    const projects = this.taskCheck().jiraProjects ?? [];
    return projects.length === 0 ? null : projects.map((p) => p.key).join(', ');
  });
  protected readonly sourceRows = computed<SourceRow[]>(() => {
    const rows: (Omit<SourceRow, 'badge' | 'icon'> & { tone: StatusTone })[] = [];
    for (const source of this.taskCheck().sources) {
      const ready = source.state === 'ready';
      switch (source.kind) {
        case 'github':
          rows.push({
            key: 'github',
            name: $localize`:@@taskCheck.source.github:GitHub issues`,
            tone: 'ok',
            state: $localize`:@@taskCheck.source.ready:Ready`,
            text: $localize`:@@taskCheck.source.githubText:The issue a pull request closes: “Closes #12” in its description, or its Development list.`,
          });
          break;
        case 'gitlab':
          rows.push({
            key: 'gitlab',
            name: $localize`:@@taskCheck.source.gitlab:GitLab issues`,
            tone: 'ok',
            state: $localize`:@@taskCheck.source.ready:Ready`,
            text: $localize`:@@taskCheck.source.gitlabText:The issues a merge request closes: “Closes #12” in its description.`,
          });
          break;
        case 'azure':
          rows.push({
            key: 'azure',
            name: $localize`:@@taskCheck.source.azure:Azure Boards work items`,
            tone: 'ok',
            state: $localize`:@@taskCheck.source.ready:Ready`,
            text: $localize`:@@taskCheck.source.azureText:The work items linked to the pull request.`,
          });
          break;
        case 'jira': {
          const site = source.site ?? '';
          rows.push({
            key: 'jira',
            name: $localize`:@@taskCheck.source.jira:Jira`,
            tone: ready ? 'ok' : 'off',
            state: ready
              ? $localize`:@@taskCheck.source.connected:Connected`
              : $localize`:@@taskCheck.source.notConnected:Not connected`,
            text: ready
              ? $localize`:@@taskCheck.source.jiraText:${site}:site:. A key such as PROJ-412 in the branch name, the title or the description.`
              : $localize`:@@taskCheck.source.jiraTextNoSite:A key such as PROJ-412 in the branch name, the title or the description.`,
          });
          break;
        }
      }
    }
    rows.push({
      key: 'none',
      name: $localize`:@@taskCheck.source.none:No task linked`,
      tone: 'off',
      state: $localize`:@@taskCheck.source.fallback:Fallback`,
      text: $localize`:@@taskCheck.source.noneText:Qualor checks the change against the merge request's description and says so.`,
    });
    return rows.map(({ tone, ...row }) => ({ ...row, ...TONE_CHIPS[tone] }));
  });
  /** The picker's list: what was found, and (for no query) the ticked projects it does not hold. */
  protected readonly pickerRows = computed<readonly PickerItem[]>(() => {
    const found = this.found();
    if (this.query() !== '') return found;
    const ids = new Set(found.map((p) => p.id));
    return [...found, ...this.ticked().filter((p) => !ids.has(p.id))];
  });
  private readonly tickedIds = computed(() => new Set(this.ticked().map((p) => p.id)));

  constructor() {
    effect(() => {
      this.organizationId();
      untracked(() => {
        this.generation++;
        // A read still in flight is dropped, and its end no longer resets the loading.
        this.pickerReads++;
        this.pickerLoading.set(false);
        this.mode.set(null);
        this.asked.set(null);
        this.error.set(null);
        this.busy.set(false);
        this.closeDialog();
      });
    });
  }

  protected isTicked(id: string): boolean {
    return this.tickedIds().has(id);
  }

  protected toggle(item: PickerItem, event: Event): void {
    const on = isChecked(event);
    this.ticked.update((all) => {
      const rest = all.filter((p) => p.id !== item.id);
      return on ? [...rest, item] : rest;
    });
  }

  protected search(event: Event): void {
    const query = inputValue(event);
    this.query.set(query);
    void this.readPicker(query, this.generation);
  }

  /** Switch on, or Confirm: opens the dialog with the notice of the settings as saved. */
  protected askSwitchOn(): void {
    if (this.busy()) return;
    this.openOn(this.review(), false);
  }

  /** Change (the Jira projects): the picker alone, starting from the saved list. */
  protected askJira(): void {
    if (this.busy()) return;
    this.mode.set('jira');
    this.startPicker(this.review(), false);
    this.open('jira');
  }

  protected cancel(): void {
    this.mode.set(null);
    this.asked.set(null);
    this.closeDialog();
  }

  /** Switch off: stored Jira projects as they are, no dialog. */
  protected async switchOff(): Promise<void> {
    if (this.busy()) return;
    await this.send({ enabled: false, jiraProjects: this.savedJira(this.review()) }, (err) =>
      this.refusalText(err),
    );
  }

  /** Confirm in the switch-on dialog: the ticked projects and the provider the dialog showed. */
  protected async confirmOn(): Promise<void> {
    const asked = this.asked();
    if (!asked || this.busy() || this.pickerLoading()) return;
    const acknowledgeDataSharing = { host: asked.host, model: asked.model, models: asked.models };
    await this.send(
      {
        enabled: true,
        jiraProjects: this.jiraConnected() ? this.tickedBody() : this.savedJira(this.review()),
        acknowledgeDataSharing,
      },
      (err, id, generation) => this.refusedOn(err, id, generation),
    );
  }

  /** Save in the Jira dialog: the switch as saved, the ticked projects, no acknowledgement. */
  protected async saveJira(): Promise<void> {
    if (this.busy() || this.pickerLoading()) return;
    await this.send(
      { enabled: this.taskCheck().enabled, jiraProjects: this.tickedBody() },
      (err, id, generation) => this.refusedJira(err, id, generation),
    );
  }

  private tickedBody(): TaskCheckJiraProject[] {
    return this.ticked().map((p) => ({ id: p.id, key: p.key }));
  }

  private savedJira(review: OrgAiReview): TaskCheckJiraProject[] | null {
    return review.taskCheck.jiraProjects?.map((p) => ({ id: p.id, key: p.key })) ?? null;
  }

  /**
   * Sends a `PUT`; the answer goes up and closes the dialog. `refusal` handles a failure and
   * returns the message to show, or undefined when it handled it all.
   */
  private async send(
    body: TaskCheckBody,
    refusal: (
      err: unknown,
      id: string,
      generation: number,
    ) => Promise<string | undefined> | string | undefined,
  ): Promise<void> {
    const id = this.organizationId();
    const generation = this.generation;
    this.busy.set(true);
    this.error.set(null);
    try {
      const saved = await ok(
        this.api.client.PUT('/api/v0/organizations/{id}/ai/review/task-check', {
          params: { path: { id } },
          body,
        }),
      );
      if (generation !== this.generation) return;
      this.mode.set(null);
      this.asked.set(null);
      this.closeDialog();
      this.changed.emit(saved);
    } catch (err) {
      if (generation !== this.generation) return;
      const message = (await refusal(err, id, generation)) ?? null;
      if (generation !== this.generation) return;
      if (message !== null) {
        // The message stands under the head, behind a modal: the dialog goes.
        this.cancel();
        this.error.set(message);
      }
    } finally {
      if (generation === this.generation) this.busy.set(false);
    }
  }

  /** A failed switch-on: the consent 409s ask again with the settings as they are now. */
  private async refusedOn(err: unknown, id: string, generation: number) {
    if (
      err instanceof ApiError &&
      err.status === 409 &&
      (err.code === 'TASK_CHECK_CONSENT_REQUIRED' || err.code === 'TASK_CHECK_PROVIDER_CHANGED')
    ) {
      const fresh = await this.reread(id, generation);
      if (generation !== this.generation) return undefined;
      if (fresh?.enabled && fresh.taskCheck.notice !== null && fresh.provider !== null) {
        this.openOn(fresh, err.code === 'TASK_CHECK_PROVIDER_CHANGED');
        return undefined;
      }
      this.cancel();
      return fresh === null ? undefined : problemMessage(err);
    }
    return this.refusalText(err);
  }

  /** A failed Jira save: a consent 409 means the provider changed; the settings are read again. */
  private async refusedJira(err: unknown, id: string, generation: number) {
    if (
      err instanceof ApiError &&
      err.status === 409 &&
      (err.code === 'TASK_CHECK_CONSENT_REQUIRED' || err.code === 'TASK_CHECK_PROVIDER_CHANGED')
    ) {
      await this.reread(id, generation);
      if (generation === this.generation) this.cancel();
      return undefined;
    }
    return this.refusalText(err);
  }

  private refusalText(err: unknown): string {
    return aiReviewRefusal(err) ?? problemMessage(err);
  }

  /** Reads the settings again for the dialog to show the provider now; null when it failed. */
  private async reread(id: string, generation: number): Promise<OrgAiReview | null> {
    try {
      const fresh = await ok(
        this.api.client.GET('/api/v0/organizations/{id}/ai/review', { params: { path: { id } } }),
      );
      if (generation !== this.generation) return null;
      this.changed.emit(fresh);
      return fresh;
    } catch (err) {
      if (generation === this.generation) this.error.set(problemMessage(err));
      return null;
    }
  }

  /** Opens the switch-on dialog for `review`'s provider and notice. */
  private openOn(review: OrgAiReview, changed: boolean): void {
    const provider = review.provider;
    const notice = review.taskCheck.notice;
    if (provider === null || notice === null) return;
    this.asked.set({
      host: provider.host,
      model: provider.model,
      models: provider.models,
      notice,
      changed,
    });
    this.mode.set('on');
    if (this.jiraConnectedIn(review)) this.startPicker(review, changed);
    this.open('on');
  }

  private jiraConnectedIn(review: OrgAiReview): boolean {
    return review.taskCheck.sources.some((s) => s.kind === 'jira' && s.state === 'ready');
  }

  /**
   * Starts the picker: the saved list ticked (or, asking again, what is ticked now), and the first
   * page of projects read.
   */
  private startPicker(review: OrgAiReview, keepTicked: boolean): void {
    const saved = review.taskCheck.jiraProjects;
    this.query.set('');
    this.found.set([]);
    this.pickerError.set(null);
    if (!keepTicked) {
      this.ticked.set((saved ?? []).map((p) => ({ id: p.id, key: p.key, name: null })));
      this.preTick = saved === null;
    }
    void this.readPicker('', this.generation);
  }

  /**
   * Reads the Jira projects for `query`. While `preTick` holds (a list never chosen), the first
   * answer ticks the projects the organisation's Qualor projects are mapped to. A failed read
   * shows its message in place of the list and keeps what is ticked (S21).
   */
  private async readPicker(query: string, generation: number): Promise<void> {
    const read = ++this.pickerReads;
    this.pickerLoading.set(true);
    try {
      const answer = await ok(
        this.api.client.GET('/api/v0/organizations/{id}/ai/review/jira-projects', {
          params: { path: { id: this.organizationId() }, query: { query } },
        }),
      );
      if (read !== this.pickerReads || generation !== this.generation) return;
      this.pickerError.set(null);
      this.found.set(answer.items.map((p) => ({ id: p.id, key: p.key, name: p.name })));
      if (this.preTick) {
        this.preTick = false;
        this.ticked.set(answer.mapped.map((p) => ({ id: p.id, key: p.key, name: p.name })));
      }
    } catch (err) {
      if (read !== this.pickerReads || generation !== this.generation) return;
      this.found.set([]);
      this.pickerError.set(problemMessage(err));
    } finally {
      if (read === this.pickerReads) this.pickerLoading.set(false);
    }
  }

  private open(mode: Mode): void {
    openAfterRender(
      this.injector,
      () => this.dialog()?.nativeElement,
      () => this.mode() === mode,
    );
  }

  private closeDialog(): void {
    const element = this.dialog()?.nativeElement;
    if (element?.open) closeModal(element);
  }
}
