import type { HttpFn } from '../http';
import { HttpError } from '../http';
import { serverHost } from '../server-url';
import type { Prompts } from '../ui/prompts';
import { authorizeUrl, type PendingSignIns, type SignInAnswer } from './authorize';
import { chooseClient, readStoredDcr, writeStoredDcr } from './client-choice';
import { registerClient } from './dcr';
import { installId } from './install-id';
import { fetchMetadata, type AuthServerMetadata } from './metadata';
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
    const { prompts, http } = this.deps;
    if (this.deps.webUi) {
      return this.tokenSignIn(
        serverUrl,
        `${this.deps.appName} runs in a browser and cannot receive the sign-in answer.`,
      );
    }
    let found;
    try {
      found = await fetchMetadata(serverUrl, http(serverUrl));
    } catch (err) {
      if (err instanceof HttpError) return this.tokenSignIn(serverUrl, err.message);
      throw err;
    }
    if (!found.ok) return this.tokenSignIn(serverUrl, found.message);
    const metadata = found.metadata;

    const redirectUri = await this.deps.redirectUri();
    let choice = chooseClient({
      metadata,
      redirectUri,
      installId: await installId(this.deps.secrets),
      storedDcr: await readStoredDcr(this.deps.secrets, serverUrl),
      preferDcr: false,
      appName: this.deps.appName,
    });
    let registeredNow = false;
    for (;;) {
      if (choice.kind === 'token') return this.tokenSignIn(serverUrl, choice.reason);
      if (choice.kind === 'register') {
        const reg = await registerClient(metadata, redirectUri, http(serverUrl));
        if (!reg.ok) return this.tokenSignIn(serverUrl, reg.message);
        await writeStoredDcr(this.deps.secrets, serverUrl, reg.client);
        registeredNow = true;
        choice = { kind: 'dcr', clientId: reg.client.clientId };
      }
      const attempt = await this.browserSignIn(serverUrl, metadata, choice.clientId, redirectUri);
      if (attempt === 'failed') return null;
      if (attempt !== 'unfinished') return attempt.session;

      const canRegister = metadata.registrationEndpoint !== null && !registeredNow;
      const actions = canRegister ? ([REGISTER, USE_TOKEN] as const) : ([USE_TOKEN] as const);
      const picked = await prompts.choose(
        `Sign-in to ${serverHost(serverUrl)} did not finish.`,
        actions,
      );
      if (picked === undefined) return null;
      if (picked === REGISTER) {
        choice = { kind: 'register' };
        continue;
      }
      return this.tokenSignIn(serverUrl, null);
    }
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
