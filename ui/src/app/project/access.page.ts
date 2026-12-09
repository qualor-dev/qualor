import { DOCUMENT } from '@angular/common';
import {
  afterNextRender,
  Component,
  computed,
  effect,
  type ElementRef,
  inject,
  Injector,
  input,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, done, ok } from '../api/api';
import type { GrantRole, ProjectGrant, ProjectInheritedAccess } from '../api/types';
import { ApiError, problemMessage } from '../api/errors';
import { roleLabel } from '../auth/permissions';
import { SessionStore } from '../auth/session';
import { label } from '../i18n/labels';
import { OrgContext } from '../org/org-context';
import { DateTimePipe } from '../shared/date-time.pipe';
import { closeModal, openAfterRender } from '../shared/dialog';
import { keepFocus, rowAt, rowByKey } from '../shared/focus';
import { inputValue } from '../shared/forms';
import { Icon } from '../shared/icon';
import { KeysetList } from '../shared/keyset';
import { onPhone } from '../shared/media';
import { UserPicker, type UserSource, type UserSuggestion } from '../shared/user-picker';
import { CurrentProject } from './current-project';

/** The roles a project grant may carry (rbac-audit.md §3.2: `admin` is organisation-wide only). */
const GRANT_ROLES: readonly GrantRole[] = ['project_admin', 'member', 'viewer'];

/** A change the confirmation dialog asks about. */
type Pending =
  | { kind: 'change'; grant: ProjectGrant; role: GrantRole; question: string }
  | { kind: 'remove'; grant: ProjectGrant; question: string };

/**
 * Project → Access (rbac-audit.md §16, §17): the project's role grants, which add a role on this
 * project only to whatever the person's organisation role gives. In every edition since
 * 5B (§1.3), through the core API. Org admins add a grant, change and remove one. The name field
 * suggests the active users without a grant on the project (`GET /users/search?excludeProject=`: a
 * grant may go to anyone active, a member of the organisation or not, §16); a picked one is
 * granted at once, a name typed without a pick is looked up first (`GET /users/lookup`), then
 * `PUT /projects/{id}/members/{userId}`.
 * Nothing is asked while the caller cannot read the organisation's members (`org.members.read`).
 *
 * Step 5 of the redesign (spec §7.5): the grants in a panel with since when each role was given,
 * the roles legend beside them, the add form in an "Add member" dialog (a refusal stays in it), and
 * the confirmations of a role change or removal in the page's own dialog instead of the browser's
 * `confirm()`; Cancel or Escape changes nothing and puts a chosen role back.
 */
@Component({
  selector: 'q-access-page',
  imports: [DateTimePipe, Icon, RouterLink, UserPicker],
  templateUrl: './access.page.html',
  styleUrl: './access.page.css',
})
export class AccessPage {
  private readonly api = inject(Api);
  private readonly session = inject(SessionStore);
  private readonly org = inject(OrgContext);
  private readonly store = inject(CurrentProject);
  private readonly injector = inject(Injector);
  private readonly document = inject(DOCUMENT);
  readonly projectId = input.required<string>();

  protected readonly list = new KeysetList<ProjectGrant, string>((projectId, cursor) =>
    ok(
      this.api.client.GET('/api/v0/projects/{id}/members', {
        params: { path: { id: projectId }, query: { limit: 100, ...(cursor ? { cursor } : {}) } },
      }),
    ),
  );

  protected readonly inherited = new KeysetList<ProjectInheritedAccess, string>(
    (projectId, cursor) =>
      ok(
        this.api.client.GET('/api/v0/projects/{id}/inherited-access', {
          params: { path: { id: projectId }, query: { limit: 100, ...(cursor ? { cursor } : {}) } },
        }),
      ),
  );

  protected readonly project = computed(() => {
    const project = this.store.current();
    return project?.id === this.projectId() ? project : null;
  });
  /** Who sees the grants: those who read the members of the project's organisation. */
  protected readonly allowed = computed(() => {
    const project = this.project();
    return project !== null && this.session.orgCan(project.organizationId, 'org.members.read');
  });
  protected readonly canManage = computed(() => {
    const project = this.project();
    return (
      this.allowed() &&
      project !== null &&
      this.session.orgCan(project.organizationId, 'org.members.manage')
    );
  });
  protected readonly roles = GRANT_ROLES;
  protected readonly username = signal('');
  /** The suggestion picked in the dialog; null for a name typed without a pick. */
  protected readonly picked = signal<UserSuggestion | null>(null);
  protected readonly role = signal<GrantRole>('viewer');
  /** The role chosen in each row's select, until it is sent. */
  protected readonly chosen = signal<Readonly<Record<string, GrantRole>>>({});
  protected readonly usernameError = signal<string | null>(null);
  protected readonly error = signal<string | null>(null);
  protected readonly announcement = signal<string | null>(null);
  protected readonly busy = signal(false);
  /** `GET /users/search` takes 2 characters, or 1 from an instance admin. */
  protected readonly searchMin = computed(() => (this.session.user()?.isInstanceAdmin ? 1 : 2));
  protected readonly isInstanceAdmin = computed(
    () => this.session.user()?.isInstanceAdmin === true,
  );
  /**
   * The suggestions: the active users without a grant on this project yet (the server leaves the
   * granted ones out, so ten suggestions are ten people one can still give a role).
   */
  protected readonly searchUsers: UserSource = async (q) => {
    const projectId = this.projectId();
    const found = await ok(
      this.api.client.GET('/api/v0/users/search', {
        params: { query: { q, excludeProject: projectId } },
      }),
    );
    return found.users;
  };
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');
  private readonly table = viewChild<ElementRef<HTMLElement>>('table');
  private readonly picker = viewChild(UserPicker);
  private readonly addDialog = viewChild<ElementRef<HTMLDialogElement>>('addDialog');
  private readonly confirmDialog = viewChild<ElementRef<HTMLDialogElement>>('confirmDialog');
  /** A refused add, shown in the dialog that is still open. */
  protected readonly addError = signal<string | null>(null);
  /** The change the confirmation dialog asks about; null while it is closed. */
  protected readonly pending = signal<Pending | null>(null);
  /** A refused change or removal, shown in the question that asked (step 11). */
  protected readonly confirmError = signal<string | null>(null);
  /** The question's title names the person (step 11). */
  protected readonly confirmTitle = computed(() => {
    const pending = this.pending();
    if (!pending) return '';
    const name = pending.grant.username;
    return pending.kind === 'remove'
      ? $localize`:@@access.removeTitleNamed:Remove the role of ${name}:name:`
      : $localize`:@@access.changeTitleNamed:Change the role of ${name}:name:`;
  });
  /** Counts project changes: an answer for an earlier project is dropped. */
  private generation = 0;

  constructor() {
    effect(() => this.store.use(this.projectId()));
    effect(() => {
      const projectId = this.project()?.id ?? null;
      const allowed = this.allowed();
      untracked(() => {
        this.generation++;
        this.announcement.set(null);
        this.error.set(null);
        this.usernameError.set(null);
        this.chosen.set({});
        if (projectId && allowed) {
          void this.list.reset(projectId);
          void this.inherited.reset(projectId);
        } else {
          this.list.clear();
          this.inherited.clear();
        }
      });
    });
  }

  protected roleText(role: string): string {
    return roleLabel(role);
  }

  protected sourceText(source: ProjectInheritedAccess['source']): string {
    return label('inheritedSource', source);
  }

  protected selectOrganization(): void {
    const orgId = this.project()?.organizationId;
    if (orgId) this.org.select(orgId);
  }

  protected chosenRole(grant: ProjectGrant): GrantRole {
    return this.chosen()[grant.userId] ?? grant.role;
  }

  protected choose(grant: ProjectGrant, event: Event): void {
    this.chosen.update((all) => ({ ...all, [grant.userId]: inputValue(event) as GrantRole }));
    // A phone's row has no room for Change role, and its picker commits once: the select asks.
    if (onPhone(this.document)) this.changeRole(grant);
  }

  protected setUsername(value: string): void {
    this.username.set(value);
    this.usernameError.set(null);
  }

  protected setRole(event: Event): void {
    this.role.set(inputValue(event) as GrantRole);
  }

  protected changeRole(grant: ProjectGrant): void {
    const project = this.project();
    const role = this.chosenRole(grant);
    if (this.busy() || !project || role === grant.role) return;
    this.ask({
      kind: 'change',
      grant,
      role,
      question: $localize`:@@access.confirmChange:Change the role of ${grant.username}:name: on ${project.name}:project: to ${this.roleText(role)}:role:?`,
    });
  }

  /** Changes a role; the refusal's words when the server refuses, else null. */
  private async applyChange(grant: ProjectGrant, role: GrantRole): Promise<string | null> {
    const project = this.project();
    if (this.busy() || !project) return null;
    let refusal: string | null = null;
    await this.run(
      async (current) => {
        const saved = await ok(
          this.api.client.PUT('/api/v0/projects/{id}/members/{userId}', {
            params: { path: { id: project.id, userId: grant.userId } },
            body: { role },
          }),
        );
        if (!current()) return;
        await this.list.refresh();
        this.chosen.update((all) => without(all, saved.userId));
        this.announcement.set(this.grantedText(saved));
        keepFocus(
          this.injector,
          this.document,
          () => rowByKey(this.table()?.nativeElement, saved.userId)?.querySelector('select'),
          () => this.heading().nativeElement,
        );
      },
      (message) => (refusal = message),
    );
    return refusal;
  }

  /** Puts a row's select back to the stored role (the `[selected]` binding alone cannot). */
  private resetChoice(grant: ProjectGrant): void {
    this.chosen.update((all) => without(all, grant.userId));
    const select = rowByKey(this.table()?.nativeElement, grant.userId)?.querySelector('select');
    if (select) select.value = grant.role;
  }

  protected remove(grant: ProjectGrant): void {
    const project = this.project();
    if (this.busy() || !project) return;
    this.ask({
      kind: 'remove',
      grant,
      question: $localize`:@@access.confirmRemove:Remove the role of ${grant.username}:name: on ${project.name}:project:? Their organization role, if they have one, still applies.`,
    });
  }

  private ask(pending: Pending): void {
    this.confirmError.set(null);
    this.pending.set(pending);
    openAfterRender(
      this.injector,
      () => this.confirmDialog()?.nativeElement,
      () => this.pending() !== null,
    );
  }

  /**
   * Answers the question. It stays open until the server has answered, and a refusal stays in it
   * with its reason, as a branch delete's does; closed meanwhile (Escape), it opens again on one.
   */
  protected async confirmPending(): Promise<void> {
    const pending = this.pending();
    if (!pending || this.busy()) return;
    this.confirmError.set(null);
    const refusal =
      pending.kind === 'change'
        ? await this.applyChange(pending.grant, pending.role)
        : await this.applyRemove(pending.grant);
    if (refusal === null) {
      // Cleared first: the dialog's close event then reads no pending change to cancel.
      if (this.pending() === pending) this.pending.set(null);
      this.closeConfirm();
      return;
    }
    this.pending.set(pending);
    this.confirmError.set(refusal);
    openAfterRender(
      this.injector,
      () => this.confirmDialog()?.nativeElement,
      () => this.pending() === pending,
    );
  }

  /** Cancel, Escape or the dialog closing otherwise: nothing changes, a chosen role goes back. */
  protected cancelPending(): void {
    const pending = this.pending();
    this.pending.set(null);
    this.confirmError.set(null);
    this.closeConfirm();
    if (pending?.kind === 'change') this.resetChoice(pending.grant);
  }

  private closeConfirm(): void {
    const dialog = this.confirmDialog()?.nativeElement;
    if (dialog) closeModal(dialog);
  }

  /** Removes a grant; the refusal's words when the server refuses, else null. */
  private async applyRemove(grant: ProjectGrant): Promise<string | null> {
    const project = this.project();
    if (this.busy() || !project) return null;
    const index = this.list.items().findIndex((g) => g.userId === grant.userId);
    let refusal: string | null = null;
    await this.run(
      async (current) => {
        await done(
          this.api.client.DELETE('/api/v0/projects/{id}/members/{userId}', {
            params: { path: { id: project.id, userId: grant.userId } },
          }),
        );
        if (!current()) return;
        await this.list.refresh();
        this.announcement.set(
          $localize`:@@access.removed:The role of ${grant.username}:name: on this project was removed.`,
        );
        keepFocus(
          this.injector,
          this.document,
          // The next person's role: their Change role is muted until another role is chosen.
          () => rowAt(this.table()?.nativeElement, index)?.querySelector('select'),
          () => rowAt(this.table()?.nativeElement, index)?.querySelector('button'),
          () => this.heading().nativeElement,
        );
      },
      (message) => (refusal = message),
    );
    return refusal;
  }

  protected openAdd(): void {
    this.picker()?.clear();
    this.username.set('');
    this.picked.set(null);
    this.addError.set(null);
    this.usernameError.set(null);
    // Each grant starts from the least role (the last one chosen may have been Project admin).
    this.role.set('viewer');
    openAfterRender(this.injector, () => this.addDialog()?.nativeElement);
  }

  /** The dialog closed (Cancel, Escape, an addition): a search still on its way is dropped. */
  protected addClosed(): void {
    this.picker()?.close();
  }

  protected closeAdd(): void {
    this.picker()?.close();
    const dialog = this.addDialog()?.nativeElement;
    if (dialog) closeModal(dialog);
  }

  /**
   * Grants the role to the user picked, or to the one of the name typed (`GET /users/lookup`
   * first), with `PUT`.
   */
  protected async add(event: Event): Promise<void> {
    event.preventDefault();
    const project = this.project();
    const username = this.username().trim();
    const picked = this.picked();
    const role = this.role();
    if (this.busy() || !project) return;
    this.picker()?.close();
    // A refusal of an earlier try is not this one's: the dialog reopens only on its own.
    this.usernameError.set(null);
    if (!username) {
      this.fieldError($localize`:@@access.usernameRequired:Enter a user name.`);
      return;
    }
    await this.run(
      async (current) => {
        let user: UserSuggestion;
        try {
          user =
            picked?.username === username
              ? picked
              : await ok(
                  this.api.client.GET('/api/v0/users/lookup', { params: { query: { username } } }),
                );
        } catch (err) {
          if (err instanceof ApiError && (err.status === 404 || err.status === 422)) {
            if (current()) {
              this.fieldError(
                $localize`:@@access.noSuchUser:No active user has that name. Check the spelling, or ask an instance administrator to create the user.`,
              );
            }
            return;
          }
          throw err;
        }
        if (!current()) return;
        const existing = this.list.items().find((g) => g.userId === user.id);
        if (existing) {
          this.fieldError(
            $localize`:@@access.alreadyGranted:${existing.username}:name: already has a role on this project. Change it in the table.`,
          );
          return;
        }
        const saved = await ok(
          this.api.client.PUT('/api/v0/projects/{id}/members/{userId}', {
            params: { path: { id: project.id, userId: user.id } },
            body: { role },
          }),
        );
        if (!current()) return;
        this.picker()?.clear();
        this.username.set('');
        this.picked.set(null);
        this.closeAdd();
        await this.list.refresh();
        this.announcement.set(this.grantedText(saved));
      },
      (message) => this.addError.set(message),
    );
    // Closed while the server answered (Escape, Cancel): the dialog opens again on a refusal.
    if (this.usernameError() !== null || this.addError() !== null) {
      openAfterRender(this.injector, () => this.addDialog()?.nativeElement);
    }
  }

  private grantedText(grant: ProjectGrant): string {
    return $localize`:@@access.granted:${grant.username}:name: now has the role ${this.roleText(grant.role)}:role: on this project.`;
  }

  private fieldError(message: string): void {
    this.usernameError.set(message);
    afterNextRender(() => this.picker()?.focus(), {
      injector: this.injector,
    });
  }

  /**
   * Runs one change; while one runs, the buttons stay enabled (and focusable) but do nothing. An
   * answer that arrives after the project changed is dropped (`current()` is false then).
   */
  private async run(
    action: (current: () => boolean) => Promise<void>,
    onError?: (message: string) => void,
  ): Promise<void> {
    const generation = this.generation;
    const current = () => generation === this.generation;
    this.busy.set(true);
    this.error.set(null);
    this.addError.set(null);
    this.announcement.set(null);
    try {
      await action(current);
    } catch (err) {
      if (!current()) return;
      if (onError) {
        onError(problemMessage(err));
        return;
      }
      this.error.set(problemMessage(err));
      keepFocus(this.injector, this.document, () => this.heading().nativeElement);
    } finally {
      this.busy.set(false);
    }
  }
}

function without<T>(all: Readonly<Record<string, T>>, key: string): Record<string, T> {
  return Object.fromEntries(Object.entries(all).filter(([k]) => k !== key));
}
