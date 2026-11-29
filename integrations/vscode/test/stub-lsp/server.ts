import { appendFileSync, readFileSync } from 'node:fs';
import path from 'node:path';
import {
  CodeActionKind,
  ConfigurationRequest,
  createConnection,
  DiagnosticSeverity,
  DocumentDiagnosticReportKind,
  LSPErrorCodes,
  Message,
  ResponseError,
  StreamMessageReader,
  StreamMessageWriter,
  TextDocumentSyncKind,
  type CodeAction,
  type DataCallback,
  type Diagnostic,
  type Disposable,
  type MessageReader,
  type WorkspaceFolder,
} from 'vscode-languageserver/node';
import {
  AI,
  BINDING,
  BRANCH_ISSUES,
  ENGINES,
  RULE_DESCRIPTION,
  SELECT_PROJECT,
  TOKEN_EXPIRED,
  TRANSITION,
  type AiParams,
  type AiResult,
  type BranchIssuesParams,
  type BranchIssuesResult,
  type EnginesParams,
  type QualorBinding,
  type QualorDiagnosticData,
  type RuleDescriptionParams,
  type RuleDescriptionResult,
  type SelectProjectParams,
  type SelectProjectResult,
  type TokenExpiredParams,
  type TransitionParams,
  type TransitionResult,
} from '../../src/protocol';

/**
 * A stand-in for `qualor lsp` in the integration tests. It appends one JSON line
 * `{ t, kind, method, params }` per event to the file in STUB_LSP_RECORD: `argv` and `env` (its
 * QUALOR_ variables only) at start, every `request` and `notification` it receives, and each
 * `response` to a request it sent. Notifications under `stub/` drive it from the tests.
 */
const recordFile = process.env.STUB_LSP_RECORD ?? '';

function record(kind: string, method: string | null, params: unknown, id?: number | string): void {
  if (recordFile === '') return;
  appendFileSync(recordFile, `${JSON.stringify({ t: Date.now(), kind, method, params, id })}\n`);
}

/** Records every message the client sends before the connection handles it. */
class RecordingReader implements MessageReader {
  constructor(private readonly inner: MessageReader) {}

  get onError(): MessageReader['onError'] {
    return this.inner.onError;
  }

  get onClose(): MessageReader['onClose'] {
    return this.inner.onClose;
  }

  get onPartialMessage(): MessageReader['onPartialMessage'] {
    return this.inner.onPartialMessage;
  }

  listen(callback: DataCallback): Disposable {
    return this.inner.listen((message) => {
      if (Message.isRequest(message)) {
        record('request', message.method, message.params ?? null, message.id ?? undefined);
      } else if (Message.isNotification(message)) {
        record('notification', message.method, message.params ?? null);
      }
      callback(message);
    });
  }

  dispose(): void {
    this.inner.dispose();
  }
}

const version = (
  JSON.parse(readFileSync(path.join(__dirname, '..', '..', 'package.json'), 'utf8')) as {
    version: string;
  }
).version;

record('argv', null, process.argv);
record(
  'env',
  null,
  Object.fromEntries(
    Object.entries(process.env).filter(([key]) => key.toUpperCase().startsWith('QUALOR_')),
  ),
);

const connection = createConnection(
  new RecordingReader(new StreamMessageReader(process.stdin)),
  new StreamMessageWriter(process.stdout),
);

let folders: WorkspaceFolder[] = [];
let aiAvailable = false;

function folderOf(uri: string): string {
  const inside = folders.find((f) => uri.startsWith(f.uri.endsWith('/') ? f.uri : `${f.uri}/`));
  return (inside ?? folders[0])?.uri ?? '';
}

/** Pulls the qualor section per folder; a failed pull is recorded, never left unhandled. */
async function pullConfiguration(): Promise<void> {
  const items = folders.map((f) => ({ scopeUri: f.uri, section: 'qualor' }));
  try {
    const result: unknown = await connection.sendRequest(ConfigurationRequest.type, { items });
    record('response', ConfigurationRequest.method, result);
  } catch (error) {
    record('response', ConfigurationRequest.method, { error: String(error) });
  }
}

connection.onInitialize((params) => {
  folders = params.workspaceFolders ?? [];
  return {
    capabilities: {
      textDocumentSync: TextDocumentSyncKind.Incremental,
      diagnosticProvider: { interFileDependencies: false, workspaceDiagnostics: false },
      codeActionProvider: { codeActionKinds: [CodeActionKind.QuickFix] },
    },
    serverInfo: { name: 'qualor', version },
  };
});

connection.onInitialized(() => {
  void pullConfiguration();
});

connection.onDidChangeConfiguration(() => {
  void pullConfiguration();
});

connection.languages.diagnostics.on((params) => {
  const uri = params.textDocument.uri;
  const items: Diagnostic[] = [];
  if (uri.endsWith('.py')) {
    const data: QualorDiagnosticData = {
      ruleKey: 'ruff:S101',
      engine: 'ruff',
      origin: 'both',
      issueId: 'i1',
      folderUri: folderOf(uri),
    };
    items.push({
      range: { start: { line: 1, character: 4 }, end: { line: 1, character: 10 } },
      severity: DiagnosticSeverity.Warning,
      source: 'Qualor',
      code: data.ruleKey,
      message: 'Use of `assert` detected',
      data,
    });
  }
  return { kind: DocumentDiagnosticReportKind.Full, items };
});

function isQualorData(value: unknown): value is QualorDiagnosticData {
  return typeof value === 'object' && value !== null && 'ruleKey' in value;
}

/** C7: the commands each Qualor diagnostic offers. */
connection.onCodeAction((params) => {
  const actions: CodeAction[] = [];
  for (const diagnostic of params.context.diagnostics) {
    const data: unknown = diagnostic.data;
    if (!isQualorData(data)) continue;
    const action = (title: string, command: string): CodeAction => ({
      title,
      kind: CodeActionKind.QuickFix,
      diagnostics: [diagnostic],
      command: { title, command, arguments: [data] },
    });
    actions.push(action('Qualor: Show rule description', 'qualor.showRule'));
    if (data.issueId !== undefined && data.engine !== 'trivy') {
      actions.push(action('Qualor: Mark as false positive', 'qualor.markFalsePositive'));
      actions.push(action("Qualor: Mark as won't fix", 'qualor.markWontFix'));
    }
    if (data.issueId !== undefined && aiAvailable) {
      actions.push(action('Qualor: Explain issue', 'qualor.explain'));
    }
  }
  return actions;
});

const RULES: Record<string, RuleDescriptionResult> = {
  'ruff:S101': {
    title: 'Use of assert detected',
    // Hostile pieces on purpose: the page must show them as text and keep no javascript: link.
    markdown:
      '## Use of `assert` detected\n\nPython removes assertions when it runs with `-O`.\n\n' +
      '<script>alert(1)</script>\n\n[run it](javascript:alert(1))',
    helpUri: 'https://docs.astral.sh/ruff/rules/assert/',
  },
  // A rule the server has only a page for.
  'custom:R1': {
    title: 'Custom rule',
    markdown: null,
    helpUri: 'https://rules.example.com/custom/R1',
  },
};

connection.onRequest(
  RULE_DESCRIPTION,
  (params: RuleDescriptionParams): RuleDescriptionResult =>
    RULES[params.ruleKey] ?? { title: params.ruleKey, markdown: null, helpUri: null },
);

/** The issue the server refuses to change (HTTP 403). */
const FORBIDDEN_ISSUE = 'i403';
const FORBIDDEN_TITLE = 'You may not change this issue.';

connection.onRequest<TransitionResult, TransitionParams>(TRANSITION, (params): TransitionResult =>
  params.issueId === FORBIDDEN_ISSUE
    ? { ok: false, status: 403, code: 'forbidden', title: FORBIDDEN_TITLE }
    : { ok: true },
);

/** The canned qualor/branchIssues answers by group ('' for the groups answer), with their delay. */
const branchAnswers = new Map<string, { answer: BranchIssuesResult; delayMs: number }>();

connection.onNotification(
  'stub/branchIssues',
  (p: { group: string | null; answer?: BranchIssuesResult; delayMs?: number; reset?: boolean }) => {
    if (p.reset === true) {
      branchAnswers.clear();
      return;
    }
    if (p.answer !== undefined) {
      branchAnswers.set(p.group ?? '', { answer: p.answer, delayMs: p.delayMs ?? 0 });
    }
  },
);

connection.onRequest(
  BRANCH_ISSUES,
  async (params: BranchIssuesParams): Promise<BranchIssuesResult> => {
    const canned = branchAnswers.get(params.group ?? '');
    if (canned === undefined) {
      return { ok: false, status: 0, code: null, title: 'The stub has no answer for this group.' };
    }
    if (canned.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, canned.delayMs));
    return canned.answer;
  },
);

const AI_MS = 2_000;

/** The issue the AI assistant suggests no change for. */
const NO_FIX_ISSUE = 'i-nofix';
/** The issue whose fix explanation holds a command link and a bidi override. */
const LINK_ISSUE = 'i-link';

/**
 * An explanation, or a fix of line 2 of the fixture's app.py (`    return "Hello, " + name`);
 * for NO_FIX_ISSUE, no fix.
 */
function aiAnswer(params: AiParams): AiResult {
  if (params.feature === 'explain') {
    return { ok: true, markdown: 'The test asserts a value that `python -O` never checks.' };
  }
  if (params.issueId === NO_FIX_ISSUE) {
    return { ok: true, explanation: 'The concatenation is already clear.', fix: null };
  }
  return {
    ok: true,
    explanation:
      params.issueId === LINK_ISSUE
        ? 'Click [Apply](command:workbench.action.reloadWindow)\u202E now.'
        : 'Build the greeting with an f-string.',
    fix: {
      startLine: 2,
      endLine: 2,
      original: ['    return "Hello, " + name'],
      replacement: ['    greeting = f"Hello, {name}"', '    return greeting'],
    },
  };
}

connection.onRequest(
  AI,
  (params: AiParams, token): Promise<AiResult | ResponseError<void>> =>
    new Promise((resolve) => {
      const cancelled = (): void => {
        record('cancelled', AI, params);
        resolve(new ResponseError(LSPErrorCodes.RequestCancelled, 'The request was cancelled.'));
      };
      if (token.isCancellationRequested) {
        cancelled();
        return;
      }
      const timer = setTimeout(() => {
        subscription.dispose();
        resolve(aiAnswer(params));
      }, AI_MS);
      const subscription = token.onCancellationRequested(() => {
        clearTimeout(timer);
        subscription.dispose();
        cancelled();
      });
    }),
);

connection.onNotification('stub/crash', () => {
  process.exit(1);
});

connection.onNotification('stub/binding', (binding: QualorBinding) => {
  aiAvailable = binding.aiAvailable;
  void connection.sendNotification(BINDING, binding);
});

connection.onNotification('stub/engines', (params: EnginesParams) => {
  void connection.sendNotification(ENGINES, params);
});

connection.onNotification('stub/selectProject', (params: SelectProjectParams) => {
  connection.sendRequest<SelectProjectResult>(SELECT_PROJECT, params).then(
    (answer) => record('response', SELECT_PROJECT, answer),
    (error: unknown) => record('response', SELECT_PROJECT, { error: String(error) }),
  );
});

connection.onNotification('stub/tokenExpired', (params: TokenExpiredParams) => {
  void connection.sendNotification(TOKEN_EXPIRED, params);
});

connection.listen();
