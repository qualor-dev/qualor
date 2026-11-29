import { LONE_SURROGATE_SOURCE, ruleHelpUri, SEVERITIES } from '@qualor/shared';
import { z } from 'zod';
import { abortError, UnreachableError } from '../../server/http';
import { httpHref } from '../diagnostics';
import { ApiError, type AiRequestView, type ConnectedApi, type RuleInfo } from './api';
import { AI_DEADLINE_MS, AI_POLL_DEFAULT_MS, MAX_CACHED_PATHS } from './limits';
import { sanitizeMarkdown } from './markdown';
import type {
  AiParams,
  AiResult,
  BranchIssuesParams,
  Failure,
  RuleDescriptionParams,
  RuleDescriptionResult,
  TransitionParams,
  TransitionResult,
} from './protocol';

const NOT_CONNECTED_TITLE = 'Not connected to a Qualor server';
const UNREADABLE_TITLE = 'The server sent an answer the editor cannot read';
const TIMEOUT_TITLE = `The AI assistant did not answer within ${AI_DEADLINE_MS / 1000} s`;

/** Malformed request params (Task 12 answers ErrorCodes.InvalidParams); the message holds no value. */
export class InvalidParamsError extends Error {
  override name = 'InvalidParamsError';
}

const LONE_SURROGATE = new RegExp(LONE_SURROGATE_SOURCE);
/** Text the server stores (its `noNul`, server/src/http/schemas.ts): no U+0000, no lone surrogate. */
const storable = (s: string): boolean => !s.includes('\u0000') && !LONE_SURROGATE.test(s);

/*
 * As the server's routes take them (server/src/routes): issue ids are uuids (`idParams`), a rule
 * key 1 to 553 characters (`ruleKeyParam`), a transition comment at most 2 000 characters
 * (`commentField`). Extra keys are dropped, not refused, for a newer extension.
 */
const ruleDescriptionSchema = z.object({
  folderUri: z.string(),
  ruleKey: z.string().min(1).max(553).refine(storable),
});
const transitionSchema = z.object({
  folderUri: z.string(),
  issueId: z.uuid(),
  status: z.enum(['false_positive', 'wont_fix']),
  comment: z.string().max(2_000).refine(storable),
});
const aiSchema = z.object({
  folderUri: z.string(),
  issueId: z.uuid(),
  feature: z.enum(['explain', 'fix']),
});

/** A group is a repository path (the server's 1 024-character path bound) or a severity. */
const branchIssuesSchema = z
  .object({
    folderUri: z.string(),
    groupBy: z.enum(['file', 'severity']),
    newCodeOnly: z.boolean(),
    group: z.string().min(1).max(1_024).refine(storable).nullable(),
  })
  .refine((p) => p.group === null || p.groupBy === 'file' || SEVERITIES.some((s) => s === p.group));

/** Validates request params; the message is fixed text, so it never echoes a value. */
function parseParams<T>(schema: z.ZodType<T>, raw: unknown, method: string): T {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) throw new InvalidParamsError(`invalid params for ${method}`);
  return parsed.data;
}
export const parseRuleDescriptionParams = (raw: unknown): RuleDescriptionParams =>
  parseParams(ruleDescriptionSchema, raw, 'qualor/ruleDescription');
export const parseTransitionParams = (raw: unknown): TransitionParams =>
  parseParams(transitionSchema, raw, 'qualor/transition');
export const parseBranchIssuesParams = (raw: unknown): BranchIssuesParams =>
  parseParams(branchIssuesSchema, raw, 'qualor/branchIssues');
export const parseAiParams = (raw: unknown): AiParams => parseParams(aiSchema, raw, 'qualor/ai');

/** Waits `ms`; an abort rejects with an AbortError at once and leaves no timer behind. */
export function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (signal.aborted) {
      reject(abortError(signal));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortError(signal));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

/** Maps an error of a request to the result the editor shows; never throws. */
export function failure(err: unknown, origin: string): Failure {
  if (err instanceof ApiError) {
    if (err.status === 401 && err.code === 'NOT_SIGNED_IN') {
      return { ok: false, status: 0, code: 'NOT_CONNECTED', title: NOT_CONNECTED_TITLE };
    }
    if (err.code === 'INVALID_RESPONSE' || err.code === 'TOO_MANY_PAGES') {
      return { ok: false, status: 0, code: null, title: UNREADABLE_TITLE };
    }
    const title = err.detail === null ? err.title : `${err.title}: ${err.detail}`;
    return { ok: false, status: err.status, code: err.code, title };
  }
  if (err instanceof UnreachableError) {
    return { ok: false, status: 0, code: 'UNREACHABLE', title: `Cannot reach ${origin}` };
  }
  return { ok: false, status: 0, code: null, title: UNREADABLE_TITLE };
}

/**
 * Rule descriptions from the server. The cache keeps server answers and 404s, never a failure
 * (a description then appears after a server hiccup); both it and the help-URI map are bounded
 * to `MAX_CACHED_PATHS` entries, oldest first.
 */
export class RuleDescriptions {
  private readonly cache = new Map<string, RuleInfo | null>();
  private readonly helpUris = new Map<string, string>();
  private failureState: string | null = null;

  /** `debug` receives one line (method, path, status) per failure state. */
  constructor(private readonly debug?: (line: string) => void) {}

  /** The local finding's help URI for a rule, used when the server has no description. */
  noteHelpUri(ruleKey: string, helpUri: string | null): void {
    if (helpUri === null || helpUri === '') return;
    this.helpUris.delete(ruleKey);
    this.helpUris.set(ruleKey, helpUri);
    evict(this.helpUris);
  }

  size(): number {
    return this.cache.size;
  }

  async describe(
    api: ConnectedApi | null,
    orgId: string | null,
    ruleKey: string,
  ): Promise<RuleDescriptionResult> {
    // Only an http(s) link, from the server or a local finding, as the diagnostics carry one.
    const fallbackUri = () => httpHref(this.helpUris.get(ruleKey) ?? ruleHelpUri(ruleKey, null));
    const fallback = (): RuleDescriptionResult => ({
      title: ruleKey,
      markdown: null,
      helpUri: fallbackUri(),
    });
    if (api === null || orgId === null) return fallback();
    const key = `${orgId}\u0000${ruleKey}`;
    let info: RuleInfo | null;
    if (this.cache.has(key)) {
      info = this.cache.get(key) ?? null;
    } else {
      try {
        info = await api.rule(ruleKey, orgId);
      } catch (err) {
        this.noteFailure(err);
        return fallback();
      }
      this.failureState = null;
      this.cache.set(key, info);
      evict(this.cache);
    }
    if (info === null) return fallback();
    return {
      title: info.name,
      markdown: info.descriptionMd === null ? null : sanitizeMarkdown(info.descriptionMd),
      helpUri: httpHref(ruleHelpUri(ruleKey, info.helpUri)) ?? fallbackUri(),
    };
  }

  private noteFailure(err: unknown): void {
    const status = err instanceof ApiError ? String(err.status) : '0';
    if (this.failureState === status) return;
    this.failureState = status;
    this.debug?.(`GET /api/v0/rules/:key ${status}`);
  }
}

/** Drops the oldest entries beyond `MAX_CACHED_PATHS`. */
function evict<K, V>(map: Map<K, V>): void {
  while (map.size > MAX_CACHED_PATHS) {
    const oldest = map.keys().next();
    if (oldest.done === true) return;
    map.delete(oldest.value);
  }
}

export async function transition(
  api: ConnectedApi,
  p: TransitionParams,
  origin: string,
): Promise<TransitionResult> {
  try {
    await api.transition(p.issueId, p.status, p.comment);
    return { ok: true };
  } catch (err) {
    return failure(err, origin);
  }
}

export function answerMarkdown(view: AiRequestView): AiResult {
  const r = view.result;
  if (r?.kind !== 'explain') return { ok: false, status: 0, code: null, title: UNREADABLE_TITLE };
  return {
    ok: true,
    markdown: `**${sanitizeMarkdown(r.summary.replace(/\s+/g, ' ').trim())}**\n\n${sanitizeMarkdown(r.explanation)}\n\n**How to fix**\n\n${sanitizeMarkdown(r.howToFix)}`,
  };
}

/** The fix of a succeeded request; a result that is not a fix answer is unreadable. */
export function answerFix(view: AiRequestView): AiResult {
  const r = view.result;
  if (r?.kind !== 'fix') return { ok: false, status: 0, code: null, title: UNREADABLE_TITLE };
  if (r.status === 'not_applicable') return { ok: true, explanation: r.explanation, fix: null };
  return {
    ok: true,
    explanation: r.explanation,
    fix: {
      startLine: r.startLine,
      endLine: r.endLine,
      original: r.original,
      replacement: r.replacement,
    },
  };
}

/**
 * Asks for an explanation or a fix and polls until it is there, waiting what the server says
 * (`Retry-After`, default `AI_POLL_DEFAULT_MS`) for at most `AI_DEADLINE_MS`. An abort rejects
 * with an AbortError (the caller answers RequestCancelled); every other failure is a result.
 */
export async function aiAnswer(
  api: ConnectedApi,
  issueId: string,
  feature: AiParams['feature'],
  signal: AbortSignal,
  o: {
    origin?: string;
    now?: () => number;
    sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  } = {},
): Promise<AiResult> {
  const now = o.now ?? Date.now;
  const sleep = o.sleep ?? abortableSleep;
  const origin = o.origin ?? 'the server';
  const checkAbort = () => {
    if (signal.aborted) throw abortError(signal);
  };
  try {
    checkAbort();
    const started = now();
    let { request: view, retryAfterMs } = await (feature === 'fix'
      ? api.aiFix(issueId)
      : api.aiExplain(issueId));
    for (;;) {
      checkAbort();
      if (view.status === 'succeeded') {
        return feature === 'fix' ? answerFix(view) : answerMarkdown(view);
      }
      if (view.status === 'failed') {
        const code = view.error?.code ?? 'UNKNOWN';
        return {
          ok: false,
          status: 200,
          code,
          title: `The AI assistant could not answer (${code})`,
        };
      }
      const remaining = AI_DEADLINE_MS - (now() - started);
      if (remaining <= 0) return timeout();
      await sleep(Math.min(retryAfterMs ?? AI_POLL_DEFAULT_MS, remaining), signal);
      checkAbort();
      ({ request: view, retryAfterMs } = await api.aiRequest(view.id));
    }
  } catch (err) {
    if (signal.aborted || (err instanceof Error && err.name === 'AbortError')) throw err;
    return failure(err, origin);
  }
}

function timeout(): Failure {
  return { ok: false, status: 0, code: 'TIMEOUT', title: TIMEOUT_TITLE };
}
