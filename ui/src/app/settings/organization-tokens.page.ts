import { DOCUMENT } from '@angular/common';
import {
  afterNextRender,
  Component,
  computed,
  DestroyRef,
  effect,
  type ElementRef,
  inject,
  Injector,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { Api, done, ok } from '../api/api';
import { fieldErrors, problemMessage } from '../api/errors';
import type { ItemOf, RequestBody } from '../api/types';
import { OrgContext } from '../org/org-context';
import { DateTimePipe } from '../shared/date-time.pipe';
import { closeModal, openAfterRender } from '../shared/dialog';
import { keepFocus, rowAt } from '../shared/focus';
import { clearField, inputValue, isChecked } from '../shared/forms';
import { Icon } from '../shared/icon';
import { KeysetList } from '../shared/keyset';
import { SecretOnce } from './secret-once';

export type OrgToken = ItemOf<'/api/v0/organizations/{id}/tokens'>;
type TokenScope = OrgToken['scopes'][number];
type OrgTokenScope = RequestBody<'/api/v0/organizations/{id}/tokens', 'post'>['scopes'][number];
const SCOPES: readonly OrgTokenScope[] = ['read', 'projects:create', 'analysis:write'];
/** The expiries offered, in days ('' = never); the server accepts 1 to 3 650. */
const EXPIRY_DAYS = ['30', '90', '365', ''];
const MAX_EXPIRY_DAYS = 3650;

function scopeLabel(scope: TokenScope): string {
  switch (scope) {
    case 'read':
      return $localize`:@@orgTokens.scope.read:Read`;
    case 'write':
      return $localize`:@@orgTokens.scope.write:Write (triage issues)`;
    case 'admin':
      return $localize`:@@orgTokens.scope.admin:Admin`;
    case 'projects:create':
      return $localize`:@@orgTokens.scope.projectsCreate:Create projects`;
    case 'analysis:write':
      return $localize`:@@orgTokens.scope.analysis:Upload analyses`;
  }
}

/**
 * Organization access tokens (`GET/POST/DELETE /organizations/{id}/tokens`), for organization admins
 * (`org.tokens.manage`). The list shows a token's prefix and metadata only; the whole token is in
 * the `POST` answer alone, shown once in `SecretOnce` and dropped on "Done", on closing the
 * dialog, on the next creation, on switching organizations, and when the page is left.
 */
@Component({
  selector: 'q-organization-tokens-page',
  imports: [DateTimePipe, Icon, SecretOnce],
  templateUrl: './organization-tokens.page.html',
})
export class OrganizationTokensPage {
  private readonly api = inject(Api);
  private readonly injector = inject(Injector);
  private readonly document = inject(DOCUMENT);
  protected readonly org = inject(OrgContext);
  protected readonly canRead = computed(() => this.org.can('org.tokens.manage'));
  protected readonly canManage = computed(() => this.org.canChange('org.tokens.manage'));
  protected readonly list = new KeysetList<OrgToken, string>((organizationId, cursor) =>
    ok(
      this.api.client.GET('/api/v0/organizations/{id}/tokens', {
        params: {
          path: { id: organizationId },
          query: { limit: 100, ...(cursor ? { cursor } : {}) },
        },
      }),
    ),
  );
  protected readonly name = signal('');
  protected readonly scopes = signal<ReadonlySet<OrgTokenScope>>(new Set(['read']));
  protected readonly expiry = signal('90');
  /** The new token's secret, until "Done", the next creation, org switch, or leaving the page. */
  protected readonly created = signal<string | null>(null);
  protected readonly error = signal<string | null>(null);
  protected readonly nameError = signal<string | null>(null);
  protected readonly scopesError = signal<string | null>(null);
  protected readonly expiryError = signal<string | null>(null);
  protected readonly announcement = signal<string | null>(null);
  protected readonly busy = signal(false);
  /** The page was left: a late answer keeps no secret and opens no dialog. */
  private destroyed = false;
  /** Counts organization changes: an answer for an earlier organization is dropped. */
  private orgGeneration = 0;
  /** The name of the token whose secret the dialog shows, until the dialog closes. */
  private createdName: string | null = null;
  /** A refused creation other than its fields, shown in the dialog that is still open. */
  protected readonly createError = signal<string | null>(null);
  /** The token the confirmation dialog asks about; null while it is closed. */
  protected readonly pendingRevoke = signal<{ token: OrgToken; question: string } | null>(null);
  protected readonly allScopes = SCOPES;
  protected readonly expiries = EXPIRY_DAYS;
  protected readonly scopeLabel = scopeLabel;
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');
  private readonly table = viewChild<ElementRef<HTMLElement>>('table');
  private readonly nameField = viewChild<ElementRef<HTMLInputElement>>('nameField');
  private readonly scopesField = viewChild<ElementRef<HTMLElement>>('scopesField');
  private readonly expiryField = viewChild<ElementRef<HTMLSelectElement>>('expiryField');
  private readonly createDialog = viewChild<ElementRef<HTMLDialogElement>>('createDialog');
  private readonly confirmDialog = viewChild<ElementRef<HTMLDialogElement>>('confirmDialog');

  constructor() {
    inject(DestroyRef).onDestroy(() => {
      this.destroyed = true;
      this.orgGeneration++;
      this.createdName = null;
      this.created.set(null);
      this.pendingRevoke.set(null);
      this.closeDialogs();
    });
    effect(() => {
      const organizationId = this.org.currentId();
      const allowed = this.canRead();
      untracked(() => {
        this.orgGeneration++;
        // Clear createdName before closing dialogs so a synchronous close event cannot announce a
        // token from the previous organization.
        this.createdName = null;
        this.created.set(null);
        this.pendingRevoke.set(null);
        this.closeDialogs();
        this.busy.set(false);
        this.error.set(null);
        this.createError.set(null);
        this.nameError.set(null);
        this.scopesError.set(null);
        this.expiryError.set(null);
        this.announcement.set(null);
        this.list.clear();
        if (organizationId && allowed) void this.list.reset(organizationId);
      });
    });
  }

  private closeDialogs(): void {
    const create = this.createDialog()?.nativeElement;
    if (create?.open) closeModal(create);
    const confirm = this.confirmDialog()?.nativeElement;
    if (confirm?.open) closeModal(confirm);
  }

  /**
   * Escape does not close the dialog while it shows the secret: one reflexive key would lose a
   * secret shown only once. Done closes it; Escape still closes the form.
   */
  protected keepSecret(event: Event): void {
    if (this.created()) event.preventDefault();
  }

  protected setName(event: Event): void {
    this.name.set(inputValue(event));
    this.nameError.set(null);
  }

  protected setExpiry(event: Event): void {
    this.expiry.set(inputValue(event));
    this.expiryError.set(null);
  }

  protected toggleScope(scope: OrgTokenScope, event: Event): void {
    const next = new Set(this.scopes());
    if (isChecked(event)) next.add(scope);
    else next.delete(scope);
    this.scopes.set(next);
    this.scopesError.set(null);
  }

  protected isExpired(token: OrgToken): boolean {
    return token.expiresAt !== null && Date.parse(token.expiresAt) <= Date.now();
  }

  /** Opens "New token" on an empty form: empty name, Read only, 90 days, no message. */
  protected openCreate(): void {
    this.createdName = null;
    this.created.set(null);
    this.name.set('');
    this.scopes.set(new Set(['read']));
    this.expiry.set('90');
    this.nameError.set(null);
    this.scopesError.set(null);
    this.expiryError.set(null);
    this.createError.set(null);
    openAfterRender(this.injector, () => this.createDialog()?.nativeElement);
  }

  /** Cancel, or Done after the secret: the dialog closes, and its close forgets the secret. */
  protected closeCreate(): void {
    const dialog = this.createDialog()?.nativeElement;
    if (dialog) closeModal(dialog);
    this.forget();
  }

  protected forget(): void {
    this.created.set(null);
    const name = this.createdName;
    if (name !== null) {
      this.createdName = null;
      this.announcement.set($localize`:@@orgTokens.createdDone:Token ${name}:name: created.`);
    }
  }

  protected async create(event: Event): Promise<void> {
    event.preventDefault();
    const organizationId = this.org.currentId();
    if (this.busy() || !organizationId) return;
    this.nameError.set(null);
    this.scopesError.set(null);
    this.expiryError.set(null);
    this.createError.set(null);
    const name = this.name().trim();
    const scopes = SCOPES.filter((s) => this.scopes().has(s));
    const days = this.expiry() === '' ? null : Number(this.expiry());
    let valid = true;
    if (!name) {
      this.nameError.set($localize`:@@orgTokens.nameRequired:Enter a name for the token.`);
      valid = false;
    }
    if (scopes.length === 0) {
      this.scopesError.set($localize`:@@orgTokens.scopeRequired:Choose at least one scope.`);
      valid = false;
    }
    if (days !== null && !(Number.isInteger(days) && days >= 1 && days <= MAX_EXPIRY_DAYS)) {
      this.expiryError.set(
        $localize`:@@orgTokens.expiryInvalid:Choose one of the offered expiries.`,
      );
      valid = false;
    }
    if (!valid) {
      this.focusFirstInvalid();
      return;
    }
    this.createdName = null;
    this.created.set(null);
    const generation = this.orgGeneration;
    await this.run(async (current) => {
      const token = await ok(
        this.api.client.POST('/api/v0/organizations/{id}/tokens', {
          params: { path: { id: organizationId } },
          body: { name, scopes, ...(days === null ? {} : { expiresInDays: days }) },
        }),
      );
      // Dropped if the user switched organizations or left the page while the token was created.
      if (!current() || this.destroyed) return;
      this.created.set(token.token);
      this.createdName = token.name;
      clearField(this.nameField(), this.name);
      this.announcement.set(
        $localize`:@@orgTokens.created:Token ${token.name}:name: created. Copy it now: it is shown only this once.`,
      );
      await this.list.refresh();
    }, true);
    if (generation !== this.orgGeneration || this.destroyed) return;
    const outcome =
      this.created() ??
      this.createError() ??
      this.nameError() ??
      this.scopesError() ??
      this.expiryError();
    if (outcome !== null) {
      openAfterRender(this.injector, () => this.createDialog()?.nativeElement);
    }
  }

  /** Asks in the page's dialog; nothing is sent until its Revoke. */
  protected revoke(token: OrgToken): void {
    if (this.busy()) return;
    this.pendingRevoke.set({
      token,
      question: $localize`:@@orgTokens.confirmRevoke:Revoke the token "${token.name}:name:"? Scripts using it stop working.`,
    });
    openAfterRender(
      this.injector,
      () => this.confirmDialog()?.nativeElement,
      () => this.pendingRevoke() !== null,
    );
  }

  protected async confirmRevoke(): Promise<void> {
    const pending = this.pendingRevoke();
    if (!pending) return;
    // Cleared first: the dialog's close event then finds nothing to cancel.
    this.pendingRevoke.set(null);
    const dialog = this.confirmDialog()?.nativeElement;
    if (dialog) closeModal(dialog);
    await this.applyRevoke(pending.token);
  }

  /** Cancel, Escape or the dialog closing otherwise: nothing is revoked. */
  protected cancelRevoke(): void {
    this.pendingRevoke.set(null);
    const dialog = this.confirmDialog()?.nativeElement;
    if (dialog?.open) closeModal(dialog);
  }

  private async applyRevoke(token: OrgToken): Promise<void> {
    const organizationId = this.org.currentId();
    if (this.busy() || !organizationId) return;
    const index = this.list.items().findIndex((t) => t.id === token.id);
    await this.run(async (current) => {
      await done(
        this.api.client.DELETE('/api/v0/organizations/{id}/tokens/{tokenId}', {
          params: { path: { id: organizationId, tokenId: token.id } },
        }),
      );
      if (!current() || this.destroyed) return;
      await this.list.refresh();
      if (!current() || this.destroyed) return;
      this.announcement.set($localize`:@@orgTokens.revoked:Token ${token.name}:name: revoked.`);
      keepFocus(
        this.injector,
        this.document,
        () => rowAt(this.table()?.nativeElement, index)?.querySelector('button'),
        () => this.heading().nativeElement,
      );
    });
  }

  /** Moves focus to the first field with an error (after the error is rendered). */
  private focusFirstInvalid(): void {
    afterNextRender(
      () => {
        if (this.nameError()) this.nameField()?.nativeElement.focus();
        else if (this.scopesError()) {
          this.scopesField()?.nativeElement.querySelector<HTMLInputElement>('input')?.focus();
        } else if (this.expiryError()) this.expiryField()?.nativeElement.focus();
      },
      { injector: this.injector },
    );
  }

  /**
   * Runs one change; while one runs, the buttons stay enabled (and focusable) but do nothing. An
   * answer that arrives after the organization changed or the page was left is dropped. A refusal
   * of the dialog's form (`inDialog`) that names no field shows in the dialog.
   */
  private async run(
    action: (current: () => boolean) => Promise<void>,
    inDialog = false,
  ): Promise<void> {
    const generation = this.orgGeneration;
    const current = () => generation === this.orgGeneration;
    this.busy.set(true);
    this.error.set(null);
    this.announcement.set(null);
    try {
      await action(current);
    } catch (err) {
      if (!current() || this.destroyed) return;
      const fields = fieldErrors(err);
      if (fields['body.name'] !== undefined) {
        this.nameError.set(
          $localize`:@@orgTokens.nameInvalid:Enter a name of at most 100 characters, without control characters.`,
        );
      } else if (fields['body.scopes'] !== undefined) {
        this.scopesError.set($localize`:@@orgTokens.scopeRequired:Choose at least one scope.`);
      } else if (fields['body.expiresInDays'] !== undefined) {
        this.expiryError.set(
          $localize`:@@orgTokens.expiryInvalid:Choose one of the offered expiries.`,
        );
      } else if (inDialog) {
        this.createError.set(problemMessage(err));
        return;
      } else {
        this.error.set(problemMessage(err));
        keepFocus(this.injector, this.document, () => this.heading().nativeElement);
        return;
      }
      this.focusFirstInvalid();
    } finally {
      if (current()) this.busy.set(false);
    }
  }
}
