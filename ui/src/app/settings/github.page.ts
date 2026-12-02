import { DOCUMENT } from '@angular/common';
import {
  computed,
  Component,
  DestroyRef,
  effect,
  ElementRef,
  inject,
  Injector,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, done, ok } from '../api/api';
import { fieldErrors, problemMessage } from '../api/errors';
import { OrgContext } from '../org/org-context';
import { DateTimePipe } from '../shared/date-time.pipe';
import { closeModal, openAfterRender } from '../shared/dialog';
import { keepFocus } from '../shared/focus';
import { clearField, inputValue, isChecked } from '../shared/forms';
import { Icon } from '../shared/icon';
import { KeysetList } from '../shared/keyset';
import { ciSetupMissingText, githubTestText, type MissingAccess } from './github-text';
import type { Connection } from './gitlab.page';
import { WEBHOOK_SECRET } from './webhook-secret';
import { trimTrailingSlashes } from '../shared/text';

/** github.md §2.2: the private key's size limit, checked before a file is read. */
const KEY_MAX_BYTES = 16 * 1024;
/** github.md §2.2: the App id as GitHub shows it (no zero, no leading zeros, a safe integer). */
const APP_ID = /^[1-9]\d{0,15}$/;

/** A base URL as the server stores it (normalised, without a trailing slash); null when not a URL. */
function normalBaseUrl(raw: string): string | null {
  try {
    return trimTrailingSlashes(new URL(raw).href);
  } catch {
    return null;
  }
}

/** The fields of the new-App form. */
type CreateField = 'url' | 'appId' | 'key' | 'secret';

/** A refused field of a connection's own forms. */
interface RowError {
  field: 'url' | 'key' | 'newSecret' | 'appId' | 'secret' | 'ref';
  message: string;
}

/** What a save of the App's address, key or webhook secret says, by what it changed. */
function savedText(s: {
  changed: boolean;
  drop: boolean;
  secret: string;
  secretStored: boolean;
  baseUrl: string;
  appId: string;
}): string {
  const { baseUrl, appId } = s;
  if (s.changed) {
    if (s.drop) {
      return $localize`:@@github.urlChangedSecretRemoved:The App now uses ${baseUrl}:url:, and its webhook secret was removed: the Re-run button does nothing now, and replies and commands are answered at the next analysis.`;
    }
    if (s.secret === '') return $localize`:@@github.urlChanged:The App now uses ${baseUrl}:url:.`;
    return s.secretStored
      ? $localize`:@@github.urlChangedSecretReplaced:The App now uses ${baseUrl}:url:, and its webhook secret was replaced.`
      : $localize`:@@github.urlChangedSecretSet:The App now uses ${baseUrl}:url:, and its webhook secret was set.`;
  }
  if (s.drop) {
    return $localize`:@@github.keyReplacedSecretRemoved:The private key of App ${appId}:appId: was replaced, and its webhook secret was removed: the Re-run button does nothing now, and replies and commands are answered at the next analysis.`;
  }
  if (s.secret === '')
    return $localize`:@@github.keyReplaced:The private key of App ${appId}:appId: was replaced.`;
  return s.secretStored
    ? $localize`:@@github.keyAndSecretReplaced:The private key and the webhook secret of App ${appId}:appId: were replaced.`
    : $localize`:@@github.keyReplacedSecretSet:The private key of App ${appId}:appId: was replaced, and its webhook secret was set.`;
}

/**
 * GitHub (github.md §2), for org admins: the organisation's GitHub App connections (the API root,
 * the App id, and the private key and optional webhook secret, which are write-only: read from
 * their fields once, sent once, never kept in the page's state, never shown, and emptied from the
 * page at every submission), a test of each against an `owner/repo` (with a warning beside a passed
 * one that lists what the App's installation lacks), and the changes the API allows (a new key, and
 * with it a new address; the App id; the webhook secret set or removed).
 * Test answers and refusals are shown in the page's own words (§5.4). Projects are mapped on the
 * GitLab tab, which maps to either provider.
 *
 * Step 8 of the redesign (spec §7.8): each App a panel whose pill says how its last test here went
 * (the server keeps no state), with its facts, the test and a quiet Delete; its forms and the new
 * App's form (a long configuration form, so on the page) in setting rows; a deletion asks in the
 * page's dialog instead of `confirm()`.
 *
 * Onboarding ("Connections"): each App says whether Add repositories can set up CI through it, and
 * otherwise why not (the Workflows or Secrets permission it lacks, or no QUALOR_PUBLIC_URL) with a
 * link to how to fix it.
 */
@Component({
  selector: 'q-github-page',
  imports: [DateTimePipe, Icon, RouterLink],
  templateUrl: './github.page.html',
  styleUrl: './scm.page.css',
})
export class GitHubPage {
  private readonly api = inject(Api);
  private readonly injector = inject(Injector);
  private readonly document = inject(DOCUMENT);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  protected readonly org = inject(OrgContext);
  /** The role manages these (`org.scm.manage`, rbac-audit.md §3.1): the page shows them. */
  protected readonly canRead = computed(() => this.org.can('org.scm.manage'));
  protected readonly canManage = computed(() => this.org.canChange('org.scm.manage'));
  protected readonly connections = new KeysetList<Connection, string>((organizationId, cursor) =>
    ok(
      this.api.client.GET('/api/v0/scm-connections', {
        params: { query: { organizationId, limit: 50, ...(cursor ? { cursor } : {}) } },
      }),
    ),
  );
  /** Only GitHub connections are this page's; the GitLab tab lists the others. */
  protected readonly apps = computed(
    () => this.connections.items().filter((c) => c.provider === 'github'), // provider-guard: this page lists GitHub connections
  );
  protected readonly url = signal('https://api.github.com');
  protected readonly appId = signal('');
  protected readonly createErrors = signal<Partial<Record<CreateField, string>>>({});
  protected readonly error = signal<string | null>(null);
  protected readonly announcement = signal<string | null>(null);
  protected readonly busy = signal(false);
  /** Test results, by connection id. */
  protected readonly results = signal<Record<string, string>>({});
  /**
   * What the App's installation lacks, by connection id, as its last passed Test with a
   * repository found it: only an App that lacks something has an entry.
   */
  protected readonly missing = signal<Record<string, readonly MissingAccess[]>>({});
  /** How each App's last test on this page went, for its pill. */
  protected readonly outcomes = signal<Record<string, 'ok' | 'failed'>>({});
  /** The deletion the confirmation dialog asks about; null while it is closed. */
  protected readonly pendingDelete = signal<{ connection: Connection; question: string } | null>(
    null,
  );
  /** Refused fields of the connections' own forms, by connection id. */
  protected readonly rowErrors = signal<Record<string, RowError>>({});
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');
  private readonly confirmDialog = viewChild<ElementRef<HTMLDialogElement>>('confirmDialog');
  private readonly urlField = viewChild<ElementRef<HTMLInputElement>>('urlField');
  private readonly appIdField = viewChild<ElementRef<HTMLInputElement>>('appIdField');
  private readonly keyField = viewChild<ElementRef<HTMLTextAreaElement>>('keyField');
  private readonly secretField = viewChild<ElementRef<HTMLInputElement>>('secretField');
  /** Counts organisation changes: an answer for an earlier organisation is dropped. */
  private orgGeneration = 0;

  constructor() {
    effect(() => {
      const organizationId = this.org.currentId();
      const admin = this.canRead();
      untracked(() => {
        this.orgGeneration++;
        this.announcement.set(null);
        this.error.set(null);
        this.createErrors.set({});
        this.results.set({});
        this.missing.set({});
        this.outcomes.set({});
        this.rowErrors.set({});
        this.emptySecrets();
        if (organizationId && admin) void this.connections.reset(organizationId);
      });
    });
    // Nothing typed into a secret field outlives the page.
    inject(DestroyRef).onDestroy(() => this.emptySecrets());
  }

  protected setUrl(event: Event): void {
    this.url.set(inputValue(event));
    this.clearCreateError('url');
  }

  protected setAppId(event: Event): void {
    this.appId.set(inputValue(event));
    this.clearCreateError('appId');
  }

  protected clearCreateError(field: CreateField): void {
    if (this.createErrors()[field] === undefined) return;
    this.createErrors.update((all) => without(all, field));
  }

  protected createError(field: CreateField): string | null {
    return this.createErrors()[field] ?? null;
  }

  protected clearRowError(connection: Connection): void {
    if (this.rowErrors()[connection.id] === undefined) return;
    this.rowErrors.update((all) => without(all, connection.id));
  }

  protected rowError(connection: Connection, field: RowError['field']): string | null {
    const error = this.rowErrors()[connection.id];
    return error?.field === field ? error.message : null;
  }

  /** Which of Contents, Workflows and Secrets the App lacks for CI setup, in one sentence. */
  protected missingText(connection: Connection): string {
    return ciSetupMissingText(connection.ciSetup.missing);
  }

  /** The name of a connection's card: its App id and address (two Apps may share an address). */
  protected label(connection: Connection): string {
    return $localize`:@@github.cardLabel:GitHub App ${connection.github?.appId ?? ''}:appId: at ${connection.baseUrl}:url:`;
  }

  /**
   * A `.pem` file chosen for a key field: at most 16 KiB (refused before it is read), read into
   * the field as text. The file input is emptied again, so the page keeps no handle on the file.
   */
  protected async loadKey(
    event: Event,
    target: HTMLTextAreaElement,
    refuse: (message: string) => void,
  ): Promise<void> {
    const input = event.target instanceof HTMLInputElement ? event.target : null;
    const file = input?.files?.[0];
    if (!input || !file) return;
    input.value = '';
    target.value = '';
    if (file.size > KEY_MAX_BYTES) {
      refuse(keyFileTooLarge());
      return;
    }
    let text: string;
    try {
      text = await file.text();
    } catch {
      refuse(keyFileUnreadable());
      return;
    }
    target.value = text;
    target.dispatchEvent(new Event('input'));
  }

  protected refuseCreateKey = (message: string): void => {
    this.createErrors.update((all) => ({ ...all, key: message }));
    this.keyField()?.nativeElement.focus();
  };

  protected refuseRowKey(connection: Connection, form: HTMLFormElement): (message: string) => void {
    return (message) => {
      this.rowErrors.update((all) => ({ ...all, [connection.id]: { field: 'key', message } }));
      form.querySelector<HTMLTextAreaElement>('textarea')?.focus();
    };
  }

  protected async create(event: Event): Promise<void> {
    event.preventDefault();
    // The key and the secret are read once and their fields emptied at once, before any check or
    // request: whatever happens next (an ignored submit, a refusal here, a 422, a network error),
    // they never stay.
    const key = this.keyField()?.nativeElement;
    const secretInput = this.secretField()?.nativeElement;
    const privateKey = key?.value ?? '';
    const secret = secretInput?.value ?? '';
    if (key) key.value = '';
    if (secretInput) secretInput.value = '';
    const organizationId = this.org.currentId();
    if (!organizationId || this.busy()) return;
    const baseUrl = this.url().trim();
    const appId = this.appId().trim();
    const errors: Partial<Record<CreateField, string>> = {};
    if (normalBaseUrl(baseUrl) === null) errors.url = badUrl();
    if (!validAppId(appId)) errors.appId = badAppId();
    if (privateKey.trim() === '') errors.key = badKey();
    else if (new TextEncoder().encode(privateKey).length > KEY_MAX_BYTES)
      errors.key = keyTooLarge();
    if (secret !== '' && !WEBHOOK_SECRET.test(secret)) errors.secret = badSecret();
    this.createErrors.set(errors);
    if (Object.keys(errors).length > 0) {
      this.focusFirstInvalid();
      return;
    }
    const generation = this.orgGeneration;
    await this.run(
      async () => {
        await ok(
          this.api.client.POST('/api/v0/scm-connections', {
            body: {
              organizationId,
              provider: 'github',
              baseUrl,
              appId,
              privateKey,
              ...(secret ? { webhookSecret: secret } : {}),
            },
          }),
        );
        if (generation !== this.orgGeneration) return;
        this.url.set('https://api.github.com');
        const urlField = this.urlField();
        if (urlField) urlField.nativeElement.value = 'https://api.github.com';
        clearField(this.appIdField(), this.appId);
        this.announcement.set($localize`:@@github.created:GitHub App added.`);
        await this.connections.refresh();
      },
      (err) => {
        const fields = fieldErrors(err);
        const refused: Partial<Record<CreateField, string>> = {};
        if (fields['body.baseUrl'] !== undefined) refused.url = badUrl();
        if (fields['body.appId'] !== undefined) refused.appId = badAppId();
        if (fields['body.privateKey'] !== undefined) refused.key = badKey();
        if (fields['body.webhookSecret'] !== undefined) refused.secret = badSecret();
        if (Object.keys(refused).length === 0) return false;
        this.createErrors.set(refused);
        this.focusFirstInvalid();
        return true;
      },
    );
  }

  /**
   * A connection's key form: a new private key, and with it, optionally, a new address. A new
   * address with a stored webhook secret needs the secret again or its removal (github.md §2.2:
   * no stored credential ever serves an address it was not entered for); refused here as the
   * server would. The key and the secret are read from their fields and emptied at once.
   */
  protected async replaceKey(connection: Connection, event: Event): Promise<void> {
    event.preventDefault();
    const form = event.target instanceof HTMLFormElement ? event.target : null;
    if (!form) return;
    const urlField = form.querySelector<HTMLInputElement>('input[type="url"]');
    const keyField = form.querySelector<HTMLTextAreaElement>('textarea');
    const secretField = form.querySelector<HTMLInputElement>('input[type="password"]');
    const dropField = form.querySelector<HTMLInputElement>('input[type="checkbox"]');
    const privateKey = takeValue(keyField);
    const secret = takeValue(secretField);
    if (this.busy()) return;
    const typed = (urlField?.value ?? connection.baseUrl).trim();
    const changed = typed !== '' && normalBaseUrl(typed) !== connection.baseUrl;
    const secretStored = connection.github?.webhookSecretSet ?? false;
    // The box is shown only while a secret is stored.
    const drop = secretStored && (dropField?.checked ?? false);
    const refuse = (field: RowError['field'], message: string) => {
      this.rowErrors.update((all) => ({ ...all, [connection.id]: { field, message } }));
      const target = { url: urlField, key: keyField, newSecret: secretField }[
        field as 'url' | 'key' | 'newSecret'
      ];
      target?.focus();
    };
    const refusal = keyFormRefusal({ typed, privateKey, secret, changed, drop, secretStored });
    if (refusal) {
      refuse(...refusal);
      return;
    }
    this.clearRowError(connection);
    const body = keyFormBody({ typed, privateKey, secret, changed, drop });
    const generation = this.orgGeneration;
    await this.run(
      async () => {
        const updated = await this.patch(connection, body);
        if (generation !== this.orgGeneration) return;
        if (dropField) dropField.checked = false;
        const appId = updated.github?.appId ?? '';
        // A secret typed here replaces the stored one, or is the first where none was stored (the
        // field is shown either way).
        this.announcement.set(
          savedText({ changed, drop, secret, secretStored, baseUrl: updated.baseUrl, appId }),
        );
      },
      (err) => {
        const refused = keyFormRefused(err, changed && secret === '');
        if (refused) refuse(...refused);
        return refused !== null;
      },
    );
  }

  protected async changeAppId(connection: Connection, event: Event): Promise<void> {
    event.preventDefault();
    const form = event.target instanceof HTMLFormElement ? event.target : null;
    const field = form?.querySelector<HTMLInputElement>('input') ?? null;
    if (!field || this.busy()) return;
    const appId = field.value.trim();
    const refuse = () => {
      this.rowErrors.update((all) => ({
        ...all,
        [connection.id]: { field: 'appId', message: badAppId() },
      }));
      field.focus();
    };
    if (!validAppId(appId)) {
      refuse();
      return;
    }
    this.clearRowError(connection);
    const generation = this.orgGeneration;
    await this.run(
      async () => {
        const updated = await this.patch(connection, { appId });
        if (generation !== this.orgGeneration) return;
        this.announcement.set(
          $localize`:@@github.appIdChanged:The App id is now ${updated.github?.appId ?? appId}:appId:.`,
        );
      },
      (err) => {
        if (fieldErrors(err)['body.appId'] === undefined) return false;
        refuse();
        return true;
      },
    );
  }

  /** Sets (or replaces) the webhook secret; the field is read once and emptied at once. */
  protected async setSecret(connection: Connection, event: Event): Promise<void> {
    event.preventDefault();
    const form = event.target instanceof HTMLFormElement ? event.target : null;
    const field = form?.querySelector<HTMLInputElement>('input[type="password"]') ?? null;
    if (!field) return;
    const secret = field.value;
    field.value = '';
    if (this.busy()) return;
    const refuse = () => {
      this.rowErrors.update((all) => ({
        ...all,
        [connection.id]: { field: 'secret', message: badSecret() },
      }));
      field.focus();
    };
    if (!WEBHOOK_SECRET.test(secret)) {
      refuse();
      return;
    }
    this.clearRowError(connection);
    const generation = this.orgGeneration;
    await this.run(
      async () => {
        await this.patch(connection, { webhookSecret: secret });
        if (generation !== this.orgGeneration) return;
        this.announcement.set($localize`:@@github.secretSet:The webhook secret was set.`);
      },
      (err) => {
        if (fieldErrors(err)['body.webhookSecret'] === undefined) return false;
        refuse();
        return true;
      },
    );
  }

  protected async removeSecret(connection: Connection): Promise<void> {
    if (this.busy()) return;
    const generation = this.orgGeneration;
    await this.run(async () => {
      await this.patch(connection, { webhookSecret: null });
      if (generation !== this.orgGeneration) return;
      this.announcement.set(
        $localize`:@@github.secretRemoved:The webhook secret was removed: the Re-run button does nothing now, and replies and commands are answered at the next analysis.`,
      );
    });
  }

  protected async test(connection: Connection, event: Event): Promise<void> {
    event.preventDefault();
    if (this.busy()) return;
    const form = event.target instanceof HTMLFormElement ? event.target : null;
    const field = form?.querySelector<HTMLInputElement>('input') ?? null;
    const projectRef = field?.value.trim() ?? '';
    const generation = this.orgGeneration;
    await this.run(
      async () => {
        const result = await ok(
          this.api.client.POST('/api/v0/scm-connections/{id}/test', {
            params: { path: { id: connection.id } },
            body: projectRef ? { projectRef } : {},
          }),
        );
        if (generation !== this.orgGeneration) return;
        const text = githubTestText(result);
        this.results.update((all) => ({ ...all, [connection.id]: text }));
        this.outcomes.update((all) => ({ ...all, [connection.id]: result.ok ? 'ok' : 'failed' }));
        // What the App lacks is a warning beside a passed Test, never a failure of its own.
        const lacks = result.ok ? (result.missingAccess ?? []) : [];
        this.missing.update((all) =>
          lacks.length > 0 ? { ...all, [connection.id]: lacks } : without(all, connection.id),
        );
        // A failure reads as one: the error alert, never the green news of a success.
        if (result.ok) this.announcement.set(text);
        else this.error.set(text);
      },
      (err) => {
        if (fieldErrors(err)['body.projectRef'] === undefined) return false;
        this.rowErrors.update((all) => ({
          ...all,
          [connection.id]: { field: 'ref', message: badRef() },
        }));
        field?.focus();
        return true;
      },
    );
  }

  /** Asks in the page's dialog; nothing is sent until its Delete. */
  protected remove(connection: Connection): void {
    if (this.busy()) return;
    const appId = connection.github?.appId ?? '';
    this.pendingDelete.set({
      connection,
      question: $localize`:@@github.confirmDelete:Delete the GitHub App ${appId}:appId: at ${connection.baseUrl}:url:? Its projects stop being decorated.`,
    });
    openAfterRender(
      this.injector,
      () => this.confirmDialog()?.nativeElement,
      () => this.pendingDelete() !== null,
    );
  }

  protected async confirmDelete(): Promise<void> {
    const pending = this.pendingDelete();
    if (!pending) return;
    // Cleared first: the dialog's close event then finds nothing to cancel.
    this.pendingDelete.set(null);
    const dialog = this.confirmDialog()?.nativeElement;
    if (dialog) closeModal(dialog);
    await this.applyDelete(pending.connection);
  }

  /** Cancel, Escape or the dialog closing otherwise: nothing is deleted. */
  protected cancelDelete(): void {
    this.pendingDelete.set(null);
    const dialog = this.confirmDialog()?.nativeElement;
    if (dialog?.open) closeModal(dialog);
  }

  private async applyDelete(connection: Connection): Promise<void> {
    if (this.busy()) return;
    const appId = connection.github?.appId ?? '';
    const generation = this.orgGeneration;
    await this.run(async () => {
      await done(
        this.api.client.DELETE('/api/v0/scm-connections/{id}', {
          params: { path: { id: connection.id } },
        }),
      );
      if (generation !== this.orgGeneration) return;
      await this.connections.refresh();
      this.rowErrors.update((all) => without(all, connection.id));
      this.results.update((all) => without(all, connection.id));
      this.missing.update((all) => without(all, connection.id));
      this.outcomes.update((all) => without(all, connection.id));
      this.announcement.set(
        $localize`:@@github.deleted:GitHub App ${appId}:appId: at ${connection.baseUrl}:url: deleted.`,
      );
      keepFocus(this.injector, this.document, () => this.heading().nativeElement);
    });
  }

  /**
   * The fix-MR switch of a connection, saved at once. Refused (or while another change runs), the
   * switch goes back to what the connection says.
   */
  protected async setFixMrs(connection: Connection, event: Event): Promise<void> {
    const toggle = event.target instanceof HTMLInputElement ? event.target : null;
    const allowed = isChecked(event);
    const was = connection.fixMrsAllowed;
    if (this.busy()) {
      if (toggle) toggle.checked = was;
      return;
    }
    const generation = this.orgGeneration;
    let saved = false;
    await this.run(async () => {
      const updated = await this.patch(connection, { fixMrsAllowed: allowed }, false);
      saved = true;
      if (generation !== this.orgGeneration) return;
      const url = updated.baseUrl;
      this.announcement.set(
        allowed
          ? $localize`:@@github.fixMrsOn:Fix MRs are on for ${url}:url:.`
          : $localize`:@@github.fixMrsOff:Fix MRs are off for ${url}:url:.`,
      );
    });
    if (!saved && toggle) toggle.checked = was;
  }

  private async patch(
    connection: Connection,
    body: {
      baseUrl?: string;
      appId?: string;
      privateKey?: string;
      webhookSecret?: string | null;
      fixMrsAllowed?: boolean;
    },
    untested = true,
  ): Promise<Connection> {
    const updated = await ok(
      this.api.client.PATCH('/api/v0/scm-connections/{id}', {
        params: { path: { id: connection.id } },
        body,
      }),
    );
    this.connections.items.update((items) => items.map((c) => (c.id === updated.id ? updated : c)));
    // Changed settings have not been tested yet; the fix-MR switch changes nothing a test checks.
    if (untested) {
      this.results.update((all) => without(all, connection.id));
      this.missing.update((all) => without(all, connection.id));
      this.outcomes.update((all) => without(all, connection.id));
    }
    return updated;
  }

  /**
   * Empties every key and secret field of the page, the new-App form's and each connection's
   * (they are never bound to state), and unticks "Drop the webhook secret".
   */
  private emptySecrets(): void {
    const root = this.host.nativeElement;
    for (const field of root.querySelectorAll<HTMLTextAreaElement | HTMLInputElement>(
      'textarea, input[type="password"]',
    )) {
      field.value = '';
    }
    // The switches are saved settings (fix MRs), not something typed: they stay as they are.
    for (const box of root.querySelectorAll<HTMLInputElement>(
      'input[type="checkbox"]:not(.switch)',
    )) {
      box.checked = false;
    }
  }

  private focusFirstInvalid(): void {
    const errors = this.createErrors();
    let field: ElementRef<HTMLInputElement> | ElementRef<HTMLTextAreaElement> | undefined;
    if (errors.url) field = this.urlField();
    else if (errors.appId) field = this.appIdField();
    else if (errors.key) field = this.keyField();
    else if (errors.secret) field = this.secretField();
    field?.nativeElement.focus();
  }

  /**
   * Runs one change; while one runs, the buttons stay enabled (and focusable) but do nothing. A
   * refused field goes to its field; anything else to the page's alert.
   */
  private async run(action: () => Promise<void>, field?: (err: unknown) => boolean): Promise<void> {
    this.busy.set(true);
    this.error.set(null);
    this.announcement.set(null);
    const generation = this.orgGeneration;
    try {
      await action();
    } catch (err) {
      if (generation !== this.orgGeneration) return;
      if (field?.(err)) return;
      this.error.set(problemMessage(err));
      keepFocus(this.injector, this.document, () => this.heading().nativeElement);
    } finally {
      this.busy.set(false);
    }
  }
}

function without<T>(all: Record<string, T>, id: string): Record<string, T> {
  return Object.fromEntries(Object.entries(all).filter(([key]) => key !== id));
}

function validAppId(appId: string): boolean {
  return APP_ID.test(appId) && Number(appId) <= Number.MAX_SAFE_INTEGER;
}

/** A write-only field's value, emptied from the page at once; '' without the field. */
function takeValue(field: HTMLInputElement | HTMLTextAreaElement | null): string {
  const value = field?.value ?? '';
  if (field) field.value = '';
  return value;
}

/** What a connection's key form holds: the typed address, the key and the secret. */
interface KeyForm {
  typed: string;
  privateKey: string;
  secret: string;
  /** The typed address differs from the stored one. */
  changed: boolean;
  /** "Drop the webhook secret" is ticked (while a secret is stored). */
  drop: boolean;
}

/** A refused field of a connection's form, with its message. */
type Refusal = [RowError['field'], string];

/** Why the key form cannot be sent, as the server would refuse it; null when it can. */
function keyFormRefusal(form: KeyForm & { secretStored: boolean }): Refusal | null {
  const { typed, privateKey, secret, changed, drop, secretStored } = form;
  if (typed === '' || normalBaseUrl(typed) === null) return ['url', badUrl()];
  if (privateKey.trim() === '') return ['key', changed ? keyForNewUrl() : badKey()];
  if (secret !== '' && drop) return ['newSecret', secretAndDrop()];
  if (secret !== '' && !WEBHOOK_SECRET.test(secret)) return ['newSecret', badSecret()];
  if (changed && secretStored && secret === '' && !drop) {
    return ['newSecret', secretForNewUrl()];
  }
  return null;
}

/** What a key form's save sends. */
interface KeyFormBody {
  baseUrl?: string;
  privateKey: string;
  webhookSecret?: string | null;
}

/** The key form's save: the address only when it changed; a typed secret, or null to drop it. */
function keyFormBody(form: KeyForm): KeyFormBody {
  const body: KeyFormBody = {
    ...(form.changed ? { baseUrl: form.typed } : {}),
    privateKey: form.privateKey,
  };
  if (form.secret !== '') body.webhookSecret = form.secret;
  else if (form.drop) body.webhookSecret = null;
  return body;
}

/**
 * The field the server refused in a key form's save, with its message; a refused secret asks for
 * it again when `secretForUrl` (a new address without one). Null for any other error.
 */
function keyFormRefused(err: unknown, secretForUrl: boolean): Refusal | null {
  const fields = fieldErrors(err);
  if (fields['body.baseUrl'] !== undefined) return ['url', badUrl()];
  if (fields['body.privateKey'] !== undefined) return ['key', badKey()];
  if (fields['body.webhookSecret'] !== undefined) {
    return ['newSecret', secretForUrl ? secretForNewUrl() : badSecret()];
  }
  return null;
}

function badUrl(): string {
  return $localize`:@@github.badUrl:Use the API address: https://api.github.com, https://api.<subdomain>.ghe.com, or your GitHub Enterprise Server's address ending in /api/v3. An internal server must be listed, with its port, by the operator in QUALOR_SCM_INTERNAL_HOSTS.`;
}

function badAppId(): string {
  return $localize`:@@github.badAppId:Use the App id from the App's settings page on GitHub: digits only, not the client id.`;
}

function badKey(): string {
  return $localize`:@@github.badKey:Paste or upload the private key GitHub generated for the App: the whole .pem file, an unencrypted RSA key of at least 2048 bits.`;
}

function keyTooLarge(): string {
  return $localize`:@@github.keyTooLarge:The private key is larger than 16 KiB. Use the .pem file GitHub generated.`;
}

function keyFileTooLarge(): string {
  return $localize`:@@github.keyFileTooLarge:The key file is larger than 16 KiB. Choose the .pem file GitHub generated.`;
}

function keyForNewUrl(): string {
  return $localize`:@@github.keyForNewUrl:Changing the address needs the private key again: Qualor sends a stored key only to the address it was saved for.`;
}

function keyFileUnreadable(): string {
  return $localize`:@@github.keyFileUnreadable:The key file could not be read. Choose the .pem file GitHub generated again, or paste the key.`;
}

function secretAndDrop(): string {
  return $localize`:@@github.secretAndDrop:Type a new webhook secret or tick "Drop the webhook secret", not both.`;
}

function badSecret(): string {
  return $localize`:@@github.badSecret:Use 16 to 256 printable characters without spaces, the same as in the App's webhook settings (openssl rand -hex 32 makes a good one).`;
}

function secretForNewUrl(): string {
  return $localize`:@@github.secretForNewUrl:Changing the address needs the webhook secret again, or tick "Drop the webhook secret".`;
}

function badRef(): string {
  return $localize`:@@github.badRef:Use owner/repo, such as acme/api.`;
}
