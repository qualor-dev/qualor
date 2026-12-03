/// <reference types="mocha" />
import assert from 'node:assert/strict';
import * as vscode from 'vscode';
import { COMMANDS, EXTENSION_ID, URI_AUTH_PATH } from '../../src/constants';
import { SET_TOKEN, type SetTokenParams } from '../../src/protocol';
import { FakePrompts } from '../helpers/fake-prompts';
import { startFakeQualor, type FakeQualor, type RecordedRequest } from '../helpers/fake-qualor';
import { api, isolateTests, records, waitFor, type StubRecord } from './support';

const PAT = `qlr_pat_${'b'.repeat(32)}`;
const USE_TOKEN = 'Use a personal access token';
const PAT_SIGNED_OUT =
  'Signed out. Your personal access token stays valid until you revoke it in Qualor.';

const config = (): vscode.WorkspaceConfiguration => vscode.workspace.getConfiguration('qualor');
const redirectUri = (): string => `${vscode.env.uriScheme}://${EXTENSION_ID}${URI_AUTH_PATH}`;
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

function isSetToken(r: StubRecord): boolean {
  return r.kind === 'notification' && r.method === SET_TOKEN;
}

/** The qualor/setToken notifications the stub got, from index `from` of records(). */
function setTokens(from = 0): SetTokenParams[] {
  return records()
    .slice(from)
    .filter(isSetToken)
    .map((r) => r.params as SetTokenParams);
}

/** The first OAuth access token the LSP got from index `from` of records(), or null. */
function oauthToken(from = 0): string | null {
  return (
    setTokens(from).find((p) => p.kind === 'oauth' && p.accessToken !== null)?.accessToken ?? null
  );
}

/** serverUrl in the LSP's last workspace/configuration answer of this test, if any. */
function lspServerUrl(): string | null | undefined {
  const answers = records().filter(
    (r) => r.kind === 'response' && r.method === 'workspace/configuration',
  );
  const last = answers[answers.length - 1]?.params;
  return Array.isArray(last) ? (last[0] as { serverUrl: string | null }).serverUrl : undefined;
}

/** The callback the server redirects the browser to, its query encoded as the server does. */
function callback(params: Record<string, string>): string {
  const url = new URL(redirectUri());
  for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
  return url.toString();
}

describe('sign-in', () => {
  isolateTests();

  let fake: FakeQualor;
  let prompts: FakePrompts;
  let requestsBefore = 0;
  const host = (): string => new URL(fake.url).host;

  before(async () => {
    fake = await startFakeQualor();
    fake.addPersonalToken(PAT, { id: 'u-pat', username: 'grace', displayName: 'Grace' });
    const qualor = await api();
    await waitFor(() => qualor.clientState() === 'running', 20_000, 'the LSP running');
  });

  after(async () => {
    await fake.close();
  });

  beforeEach(async () => {
    prompts = new FakePrompts();
    const qualor = await api();
    qualor.setPrompts(prompts);
    await qualor.reset();
    await config().update('serverUrl', fake.url, vscode.ConfigurationTarget.Global);
    await waitFor(() => lspServerUrl() === fake.url, 10_000, 'the LSP told of the server');
    requestsBefore = fake.requests.length;
  });

  /** The requests `fake` got in this test (it serves the whole suite). */
  const requests = (): RecordedRequest[] => fake.requests.slice(requestsBefore);
  const tokenRequests = (): number =>
    requests().filter((r) => r.method === 'POST' && r.path === '/oauth/token').length;

  /** qualor.signIn, where the user leaves the browser sign-in and pastes PAT instead. */
  async function signInWithToken(): Promise<void> {
    prompts.progressCancels.push(true);
    prompts.chooseAnswers.push(USE_TOKEN);
    prompts.inputAnswers.push(PAT);
    await vscode.commands.executeCommand(COMMANDS.signIn);
    await waitFor(
      () => setTokens().some((p) => p.accessToken === PAT),
      10_000,
      'the token in the LSP',
    );
  }

  /** Runs qualor.signIn up to the browser: the authorization URL, and the command still running. */
  async function startBrowserSignIn(): Promise<{ url: string; done: Thenable<unknown> }> {
    const opened = new Promise<string>((resolve) => {
      prompts.onOpen = resolve;
    });
    const done = vscode.commands.executeCommand(COMMANDS.signIn);
    const url = await Promise.race([
      opened,
      Promise.resolve(done).then(() => {
        const shown = JSON.stringify({ infos: prompts.infos, errors: prompts.errors });
        throw new Error(`The sign-in ended before it opened the browser: ${shown}`);
      }),
    ]);
    return { url, done };
  }

  /** The browser part: the user approves, and the server redirects with a code. */
  async function approve(url: string, code: string): Promise<void> {
    const q = new URL(url).searchParams;
    fake.expectCode(code, {
      challenge: q.get('code_challenge') ?? '',
      clientId: q.get('client_id') ?? '',
      redirectUri: q.get('redirect_uri') ?? '',
    });
    (await api()).handleUri(callback({ code, state: q.get('state') ?? '', iss: fake.url }));
  }

  /** A browser sign-in to `fake`, to the end: the access token the LSP got. */
  async function browserSignIn(): Promise<string> {
    const { url, done } = await startBrowserSignIn();
    await approve(url, 'c1');
    await done;
    await waitFor(() => oauthToken() !== null, 10_000, 'the OAuth token in the LSP');
    return oauthToken() ?? '';
  }

  it('signs in with a personal token and sends it to the LSP', async () => {
    await signInWithToken();
    assert.deepEqual(
      setTokens().find((p) => p.accessToken === PAT),
      { serverUrl: fake.url, accessToken: PAT, kind: 'pat' },
    );
    assert.ok(prompts.infos.includes(`Signed in to ${host()} as Grace.`), prompts.infos.join('\n'));
  });

  it('shows the session in the Accounts menu', async () => {
    const changed: string[] = [];
    const subscription = vscode.authentication.onDidChangeSessions((e) => {
      changed.push(e.provider.id);
    });
    try {
      await signInWithToken();
      await waitFor(() => changed.includes('qualor'), 10_000, 'VS Code told of the session');
      // VS Code knows the provider: for an unknown one getSession throws after 5 s. It answers
      // undefined here, as the test runner is no extension the user let use the account; the
      // Accounts menu lists the provider's getSessions().
      await vscode.authentication.getSession('qualor', [], { silent: true });
      assert.deepEqual(await (await api()).accounts(), [
        { id: fake.url, label: `Grace (${host()})`, scopes: [] },
      ]);
    } finally {
      subscription.dispose();
    }
  });

  it('keeps the token out of the trace', async () => {
    const qualor = await api();
    await config().update('trace.server', 'verbose', vscode.ConfigurationTarget.Global);
    const from = qualor.traceText().length;
    await signInWithToken();
    // Updating `trace.server` above triggers an async `qualor/setToken` with `accessToken: null`
    // before sign-in finishes; wait for a traced `qualor/setToken` carrying a string token value
    // (whether redacted or leaked) rather than matching that earlier `null` notification.
    const tokenTraces = (): string[] =>
      qualor
        .traceText()
        .slice(from)
        .split(`Sending notification '${SET_TOKEN}'.`)
        .slice(1)
        .map((chunk) => {
          const end = chunk.indexOf('}');
          return end === -1 ? '' : chunk.slice(0, end + 1);
        });
    await waitFor(
      () => tokenTraces().some((block) => block.includes('"accessToken": "')),
      10_000,
      'qualor/setToken with a token in the trace',
    );
    const trace = qualor.traceText().slice(from);
    // Verbose: the parameters were traced, the token replaced.
    assert.ok(trace.includes('"accessToken": "qlr_pat_***"'), trace);
    assert.ok(!qualor.traceText().includes(PAT), 'the token is in the output');
  });

  it('completes a browser sign-in through the URI handler', async function () {
    // The callback reaches a local VS Code only; WSL and remotes are plan 6's manual check.
    if (vscode.env.remoteName !== undefined) this.skip();
    const { url, done } = await startBrowserSignIn();
    const params = new URL(url).searchParams;
    assert.equal(params.get('redirect_uri'), redirectUri());
    // What the browser gets: env.openExternal opens the URI as VS Code parsed it.
    assert.deepEqual([...new URL(vscode.Uri.parse(url).toString(true)).searchParams], [...params]);
    await approve(url, 'c1');
    await done;
    await waitFor(() => oauthToken() !== null, 10_000, 'the OAuth token in the LSP');
    const sent = setTokens().find((p) => p.kind === 'oauth' && p.accessToken !== null);
    assert.equal(sent?.serverUrl, fake.url);
    assert.match(sent?.accessToken ?? '', /^qlr_oat_/);
  });

  it('ignores a callback with a wrong state', async () => {
    const qualor = await api();
    const { url, done } = await startBrowserSignIn();
    qualor.handleUri(callback({ code: 'c1', state: 'wrong', iss: fake.url }));
    await sleep(300);
    assert.equal(tokenRequests(), 0);
    assert.ok(
      qualor
        .traceText()
        .includes('Ignored a sign-in answer that matches no sign-in in progress (unknown-state).'),
    );
    // The real sign-in kept waiting.
    await approve(url, 'c1');
    await done;
    await waitFor(() => oauthToken() !== null, 10_000, 'the OAuth token in the LSP');
    assert.equal(tokenRequests(), 1);
  });

  it('reads the callback parameters as the server wrote them', async () => {
    // VS Code decodes Uri.query: without the extension's rebuild this reads "Denied: a ".
    const description = 'Denied: a & b = c, 100% sure';
    const { url, done } = await startBrowserSignIn();
    const state = new URL(url).searchParams.get('state') ?? '';
    (await api()).handleUri(
      callback({ error: 'access_denied', error_description: description, state, iss: fake.url }),
    );
    await done;
    assert.deepEqual(prompts.errors, [description]);
    assert.equal(tokenRequests(), 0);
  });

  it('refreshes when the LSP reports an expired token', async () => {
    const first = await browserSignIn();
    const from = records().length;
    (await api()).notifyLsp('stub/tokenExpired', { serverUrl: fake.url });
    const fresh = (): SetTokenParams | undefined =>
      setTokens(from).find((p) => p.accessToken !== null && p.accessToken !== first);
    await waitFor(() => fresh() !== undefined, 10_000, 'a new token in the LSP');
    assert.equal(fresh()?.serverUrl, fake.url);
    assert.equal(fresh()?.kind, 'oauth');
    assert.ok(
      requests().some((r) => r.path === '/oauth/token' && r.form?.grant_type === 'refresh_token'),
    );
  });

  it('after a crash the restarted LSP gets the token again', async () => {
    await signInWithToken();
    const from = records().length;
    (await api()).notifyLsp('stub/crash');
    const sentAfterRestart = (): boolean => {
      const list = records().slice(from);
      const start = list.findIndex((r) => r.kind === 'request' && r.method === 'initialize');
      return (
        start >= 0 &&
        list
          .slice(start + 1)
          .some((r) => isSetToken(r) && (r.params as SetTokenParams).accessToken === PAT)
      );
    };
    await waitFor(sentAfterRestart, 20_000, 'the token sent to the restarted LSP');
  });

  it('signs out: revokes, clears the LSP token and the Accounts entry', async () => {
    await browserSignIn();
    const from = records().length;
    await vscode.commands.executeCommand(COMMANDS.signOut);
    assert.ok(requests().some((r) => r.method === 'POST' && r.path === '/oauth/revoke'));
    await waitFor(
      () =>
        setTokens(from).some(
          (p) => p.serverUrl === fake.url && p.accessToken === null && p.kind === 'oauth',
        ),
      10_000,
      'the token cleared in the LSP',
    );
    assert.deepEqual(await (await api()).accounts(), []);
  });

  it('signs out of a personal token and says it stays valid', async () => {
    await signInWithToken();
    const from = records().length;
    await vscode.commands.executeCommand(COMMANDS.signOut);
    assert.ok(prompts.infos.includes(PAT_SIGNED_OUT), prompts.infos.join('\n'));
    await waitFor(
      () => setTokens(from).some((p) => p.accessToken === null && p.kind === 'pat'),
      10_000,
      'the token cleared in the LSP',
    );
  });

  it('asks before using a workspace-named server and sends nothing to it until confirmed', async () => {
    await signInWithToken();
    const other = await startFakeQualor(); // a second origin
    try {
      const otherHost = new URL(other.url).host;
      const toOther = (): SetTokenParams[] => setTokens().filter((p) => p.serverUrl === other.url);
      const from = records().length;
      await config().update('serverUrl', other.url, vscode.ConfigurationTarget.Workspace);
      await waitFor(
        () =>
          records()
            .slice(from)
            .some((r) => r.kind === 'response' && r.method === 'workspace/configuration'),
        10_000,
        'the configuration pulled again',
      );
      assert.equal(lspServerUrl(), null);
      assert.equal(other.requests.length, 0);
      assert.deepEqual(toOther(), []);

      prompts.confirmAnswers.push(false);
      await vscode.commands.executeCommand(COMMANDS.signIn);
      assert.deepEqual(prompts.callsOf('confirm'), [
        [
          `This workspace connects Qualor to ${otherHost}.`,
          "The address comes from the workspace's settings, which the repository can change. Your Qualor sign-in is sent only to servers you confirm.",
          `Use ${otherHost}`,
        ],
      ]);
      await sleep(300);
      assert.equal(lspServerUrl(), null);
      assert.equal(other.requests.length, 0);
      assert.deepEqual(toOther(), []);

      prompts.confirmAnswers.push(true);
      prompts.progressCancels.push(true); // then the user leaves the browser sign-in
      await vscode.commands.executeCommand(COMMANDS.signIn);
      await waitFor(() => lspServerUrl() === other.url, 10_000, 'the confirmed server in the LSP');
      // The first server's token went with the first server's URL only.
      assert.ok(
        setTokens().every((p) => p.accessToken !== PAT || p.serverUrl === fake.url),
        JSON.stringify(toOther()),
      );
    } finally {
      await other.close();
    }
  });

  it("asks before the Accounts menu's sign-in uses a workspace-named server", async () => {
    const other = await startFakeQualor(); // a second origin
    try {
      const qualor = await api();
      await config().update('serverUrl', other.url, vscode.ConfigurationTarget.Workspace);
      prompts.confirmAnswers.push(false);
      await assert.rejects(qualor.createSession(), /Sign-in did not finish\./);
      assert.deepEqual(
        prompts.callsOf('confirm').map((call) => call[0]),
        [`This workspace connects Qualor to ${new URL(other.url).host}.`],
      );
      assert.equal(other.requests.length, 0);
      assert.deepEqual(await qualor.accounts(), []);
    } finally {
      await other.close();
    }
  });
});
