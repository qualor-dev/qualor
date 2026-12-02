import type { HttpFn } from '../http';
import { HttpError } from '../http';
import { serverHost } from '../server-url';
import type { Prompts } from '../ui/prompts';
import { authorizeUrl, type PendingSignIns, type SignInAnswer } from './authorize';
import { chooseClient, readStoredDcr, writeStoredDcr } from './client-choice';
import { registerClient } from './dcr';
import { installId } from './install-id';
import { fetchMetadata, type AuthServerMetadata, type MetadataResult } from './metadata';
import { fetchAccount, patFormatProblem, validatePersonalToken } from './pat';
import { challengeS256, createState, createVerifier } from './pkce';
import type { SecretStore } from './secret-store';
import type { SessionStore, StoredSession } from './session-store';
import { exchangeCode } from './token-endpoint';

export interface SignInDeps {
  secrets: SecretStore;
  sessions: SessionStore;
  pending: PendingSignIns;
  prompts: Prompts;
  http: (serverUrl: string) => HttpFn;
  redirectUri: () => Promise<string>;
  /** The browser-only editor: the callback cannot reach the extension, so only a token works. */
  webUi: boolean;
  appName: string;
  now: () => number;
  /** How long to wait for the browser; default five minutes. */
  timeoutMs?: number;
}

const WAIT_MS = 300_000;
const REGISTER = 'Register this editor with the server';
const USE_TOKEN = 'Use a personal access token';

type Wait = SignInAnswer | 'timeout' | 'cancelled';
type Attempt = { session: StoredSession } | 'unfinished' | 'failed';

export class SignIn {
  constructor(private readonly deps: SignInDeps) {}

  /** The new session, or null when the user cancelled or the sign-in failed (already reported). */
  async run(serverUrl: string): Promise<StoredSession | null> {
    try {
      return await this.flow(serverUrl);
    } catch (err) {
      if (err instanceof HttpError) {
        this.deps.prompts.error(err.message);
        return null;
      }
      throw err;
    }
  }

  private async flow(serverUrl: string): Promise<StoredSession | null> {
    if (this.deps.webUi) {
      return this.tokenSignIn(
        serverUrl,
        `${this.deps.appName} runs in a browser and cannot receive the sign-in answer.`,
      );
    }
    const found = await this.discover(serverUrl);
    if (found instanceof HttpError || !found.ok) return this.tokenSignIn(serverUrl, found.message);
    return this.negotiate(serverUrl, found.metadata);
  }

  /** The server's sign-in metadata, or the transport error that kept it from answering. */
  private async discover(serverUrl: string): Promise<MetadataResult | HttpError> {
    try {
      return await fetchMetadata(serverUrl, this.deps.http(serverUrl));
    } catch (err) {
      if (err instanceof HttpError) return err;
      throw err;
    }
  }

  /** Browser sign-in with the client the server allows, registering or asking when it must. */
  private async negotiate(
    serverUrl: string,
    metadata: AuthServerMetadata,
  ): Promise<StoredSession | null> {
    const redirectUri = await this.deps.redirectUri();
    let choice = chooseClient({
      metadata,
      redirectUri,
      installId: await installId(this.deps.secrets),
      storedDcr: await readStoredDcr(this.deps.secrets, serverUrl),
      preferDcr: false,
      appName: this.deps.appName,
    });
    // Only the first choice can be a token: after that, the loop sets a registration or a client.
    if (choice.kind === 'token') return this.tokenSignIn(serverUrl, choice.reason);
    let registeredNow = false;
    for (;;) {
      if (choice.kind === 'register') {
        const reg = await this.register(serverUrl, metadata, redirectUri);
        if (typeof reg === 'string') return this.tokenSignIn(serverUrl, reg);
        registeredNow = true;
        choice = reg;
      }
      const attempt = await this.browserSignIn(serverUrl, metadata, choice.clientId, redirectUri);
      if (attempt === 'failed') return null;
      if (attempt !== 'unfinished') return attempt.session;

      const picked = await this.askHow(serverUrl, metadata, registeredNow);
      if (picked === undefined) return null;
      if (picked === REGISTER) {
        choice = { kind: 'register' };
        continue;
      }
      return this.tokenSignIn(serverUrl, null);
    }
  }

  /** Registers this editor with the server: the client to use, or why it could not be. */
  private async register(
    serverUrl: string,
    metadata: AuthServerMetadata,
    redirectUri: string,
  ): Promise<{ kind: 'dcr'; clientId: string } | string> {
    const reg = await registerClient(metadata, redirectUri, this.deps.http(serverUrl));
    if (!reg.ok) return reg.message;
    await writeStoredDcr(this.deps.secrets, serverUrl, reg.client);
    return { kind: 'dcr', clientId: reg.client.clientId };
  }

  /** What to do about a browser sign-in that did not finish. */
  private askHow(
    serverUrl: string,
    metadata: AuthServerMetadata,
    registeredNow: boolean,
  ): Promise<string | undefined> {
    const canRegister = metadata.registrationEndpoint !== null && !registeredNow;
    const actions = canRegister ? ([REGISTER, USE_TOKEN] as const) : ([USE_TOKEN] as const);
    return this.deps.prompts.choose(`Sign-in to ${serverHost(serverUrl)} did not finish.`, actions);
  }

  private async browserSignIn(
    serverUrl: string,
    metadata: AuthServerMetadata,
    clientId: string,
    redirectUri: string,
  ): Promise<Attempt> {
    const { prompts, pending, http } = this.deps;
    const verifier = createVerifier();
    const state = createState();
    const url = authorizeUrl({
      metadata,
      clientId,
      redirectUri,
      state,
      challenge: challengeS256(verifier),
    });
    const wait = new AbortController();
    const answered = pending.start(
      { serverUrl, issuer: metadata.issuer, state, verifier, clientId, redirectUri },
      wait.signal,
    );
    answered.catch(() => undefined);

    let outcome: Wait;
    try {
      outcome = await prompts.progress(
        `Signing in to ${serverHost(serverUrl)} in your browser…`,
        (signal) => this.waitForBrowser(url, answered, signal),
      );
    } finally {
      // Whatever ended the wait, no timer or pending entry stays behind.
      wait.abort();
    }

    if (outcome === 'timeout' || outcome === 'cancelled') return 'unfinished';
    if ('error' in outcome) {
      prompts.error(outcome.error);
      return 'unfinished';
    }
    const tokens = await exchangeCode(
      { metadata, clientId, code: outcome.code, verifier, redirectUri },
      http(serverUrl),
      this.deps.now,
    );
    if (!tokens.ok) {
      prompts.error(tokens.message);
      return 'failed';
    }
    const me = await fetchAccount(serverUrl, tokens.tokens.accessToken, http(serverUrl));
    if (!me.ok) {
      prompts.error('The server did not accept the new sign-in.');
      return 'failed';
    }
    const session: StoredSession = {
      serverUrl,
      kind: 'oauth',
      accessToken: tokens.tokens.accessToken,
      refreshToken: tokens.tokens.refreshToken,
      expiresAt: tokens.tokens.expiresAt,
      clientId,
      issuer: metadata.issuer,
      tokenEndpoint: metadata.tokenEndpoint,
      revocationEndpoint: metadata.revocationEndpoint,
      account: me.account,
      createdAt: this.deps.now(),
    };
    await this.deps.sessions.write(session);
    this.deps.prompts.info(`Signed in to ${serverHost(serverUrl)} as ${me.account.label}.`);
    return { session };
  }

  private async waitForBrowser(
    url: string,
    answered: Promise<SignInAnswer>,
    signal: AbortSignal,
  ): Promise<Wait> {
    if (!(await this.deps.prompts.openExternal(url))) {
      return { error: 'The browser could not be opened.' };
    }
    if (signal.aborted) return 'cancelled';
    return new Promise<Wait>((resolve) => {
      const finish = (result: Wait): void => {
        clearTimeout(timer);
        signal.removeEventListener('abort', onAbort);
        resolve(result);
      };
      const onAbort = (): void => finish('cancelled');
      const timer = setTimeout(() => finish('timeout'), this.deps.timeoutMs ?? WAIT_MS);
      signal.addEventListener('abort', onAbort);
      answered.then(finish, () => finish('timeout'));
    });
  }

  private async tokenSignIn(
    serverUrl: string,
    reason: string | null,
  ): Promise<StoredSession | null> {
    const { prompts, http } = this.deps;
    const host = serverHost(serverUrl);
    if (reason !== null) prompts.info(reason);
    const token = await prompts.inputBox({
      prompt: `Personal access token for ${host}`,
      placeHolder: 'qlr_pat_…',
      password: true,
      // A pasted token often brings a line end along; the trimmed value is what is stored.
      validate: (value) => patFormatProblem(value.trim()),
    });
    if (token === undefined) return null;
    const trimmed = token.trim();
    const problem = patFormatProblem(trimmed);
    if (problem !== null) {
      prompts.error(problem);
      return null;
    }
    const check = await validatePersonalToken(serverUrl, trimmed, http(serverUrl));
    if (!check.ok) {
      prompts.error(check.message);
      return null;
    }
    const session: StoredSession = {
      serverUrl,
      kind: 'pat',
      accessToken: trimmed,
      refreshToken: null,
      expiresAt: null,
      clientId: null,
      issuer: null,
      tokenEndpoint: null,
      revocationEndpoint: null,
      account: check.account,
      createdAt: this.deps.now(),
    };
    await this.deps.sessions.write(session);
    prompts.info(`Signed in to ${host} as ${check.account.label}.`);
    return session;
  }
}
