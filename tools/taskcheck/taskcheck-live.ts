import type { LlmConversation } from '../../server/src/llm/providers';
import { ownModel } from '../../server/src/llm/settings';
import { tierOfCall, type ConversationRole } from '../../server/src/review/model-tiers';
import { converseOverTools } from '../../server/src/review/tool-conversation';
import {
  chosen,
  livePrices,
  liveSenders,
  liveText,
  readCaseNames,
  readCostCap,
  readLiveEnv,
  readRuns,
  recorder,
  type Env,
  type LiveOptions,
} from '../review/review-live';
import { formatTaskReport, runTaskEval, type TaskEvalDeps, type TaskEvalReport } from './eval';
import { loadTaskCases } from './eval-set';

/*
 * Plan TC-6 Task 3: the evaluation of Task check against a real provider, run only by hand through
 * `pnpm taskcheck:live` (taskcheck.live.test.ts); no CI job runs it. It checks the cases of
 * fixtures/task-check-eval, the evaluation set and nothing else, with the server's own check: the
 * same prompts, tools, loop and verification (eval.ts), over the provider the person names. It
 * prints aggregates only (formatTaskReport): never a prompt, an answer, a line of a fixture or the
 * key.
 *
 * The provider is the one `pnpm review:live` calls, read from the same variables by the same code
 * (review-live.ts): `QUALOR_LIVE_REVIEW_URL`, `_MODEL`, `_KIND`, `_API_KEY`, the tier models and
 * their prices, `_CONTEXT_WINDOW`, `_API`, `_AUTH` and `_WORKSPACE_ID`. The run has variables of
 * its own: `QUALOR_LIVE_TASKCHECK_RUNS` (1 to 5; 3 when empty: R5, three checks of every case for
 * each provider kind), `QUALOR_LIVE_TASKCHECK_CASES` (comma-separated case names; all when empty)
 * and `QUALOR_LIVE_TASKCHECK_MAX_USD`, the cost cap in USD (above 0 and up to 1000), which every run
 * must set: no check starts once the cost so far has reached it, and it needs the prices of the
 * models the check calls. The review's own runs, cases and cap are not read. No check starts either
 * that could outlast the run's project timeout (TASKCHECK_LIVE_TIMEOUT_MS), so the report is always
 * printed (V27).
 */

/**
 * The timeout of the `taskcheck-live` project in vitest.config.ts, which tools/live-checks.test.ts
 * keeps equal to it: 6 hours (V27). The run's deadline is this long after it starts.
 */
export const TASKCHECK_LIVE_TIMEOUT_MS = 6 * 60 * 60 * 1_000;

/** What `pnpm taskcheck:live` runs with: the provider as `pnpm review:live` reads it, and its own run. */
export interface TaskLiveOptions extends Omit<LiveOptions, 'maxCostUsd'> {
  /**
   * USD (`QUALOR_LIVE_TASKCHECK_MAX_USD`, above 0 and up to 1000): no check starts once the cost so
   * far has reached it. Never left out: a live run is always capped.
   */
  maxCostUsd: number;
}

/** The roles of a check's calls (requirements.ts, trace.ts): the models of their tiers are called. */
const CHECK_ROLES = [
  'task-requirements',
  'task-trace',
] as const satisfies readonly ConversationRole[];

/**
 * A cost cap is kept only with the cost of every call known: the prices of the model of each tier a
 * check calls. Throws, naming what to set, when they are not all there.
 */
function requireCheckPrices(
  o: Pick<
    LiveOptions,
    'model' | 'strongModel' | 'fastModel' | 'prices' | 'strongPrices' | 'fastPrices'
  >,
): void {
  const prices = livePrices(o);
  const missing = new Set<string>();
  for (const role of CHECK_ROLES) {
    const tier = tierOfCall(role, null);
    if (prices(tier) !== null) continue;
    // A tier without a model of its own is priced as the model; so is every tier without them.
    const own = tier === 'standard' || o.prices === null ? null : ownModel(o, tier);
    missing.add(
      own === null
        ? 'QUALOR_LIVE_REVIEW_PRICE_IN and _OUT'
        : `QUALOR_LIVE_REVIEW_${tier.toUpperCase()}_PRICE_IN and _OUT (the ${tier} tier has a model of its own)`,
    );
  }
  if (missing.size > 0) {
    throw new Error(
      `QUALOR_LIVE_TASKCHECK_MAX_USD needs the prices of the models the check calls: set ${[...missing].join('; ')}`,
    );
  }
}

/**
 * The options of a live run from the environment: the provider through `readLiveEnv`, without the
 * review's own runs, cases and cap, then the run's own variables. Throws, naming the variable, for
 * a value it does not take, and when `QUALOR_LIVE_TASKCHECK_MAX_USD` or the prices it needs are
 * not set.
 */
export function readTaskLiveEnv(env: Env): TaskLiveOptions {
  const provider = readLiveEnv({
    ...env,
    QUALOR_LIVE_REVIEW_RUNS: undefined,
    QUALOR_LIVE_REVIEW_CASES: undefined,
    QUALOR_LIVE_REVIEW_MAX_USD: undefined,
  });
  const runs = readRuns(env, 'QUALOR_LIVE_TASKCHECK_RUNS', 3);
  const cases = readCaseNames(env, 'QUALOR_LIVE_TASKCHECK_CASES');
  const maxCostUsd = readCostCap(env, 'QUALOR_LIVE_TASKCHECK_MAX_USD');
  if (maxCostUsd === null) {
    throw new Error(
      'Set QUALOR_LIVE_TASKCHECK_MAX_USD: every live run of Task check is capped, in USD above 0 and up to 1000',
    );
  }
  requireCheckPrices(provider);
  return { ...provider, runs, cases, maxCostUsd };
}

export interface TaskLiveResult {
  report: TaskEvalReport;
  /** What is printed: the model, the scores and, if any call failed, how. Aggregates only. */
  text: string;
}

/**
 * What a live run prints: the models it ran on, the report (aggregates only) and, if any call
 * failed, how. Throws, and so prints nothing, when the text would hold the key (`liveText`).
 */
export function taskLiveText(
  o: Pick<TaskLiveOptions, 'model' | 'kind' | 'strongModel' | 'fastModel' | 'apiKey'>,
  report: TaskEvalReport,
  failures: Readonly<Record<string, number>>,
): string {
  return liveText(o, formatTaskReport(report), failures);
}

/**
 * Checks the chosen cases with the provider, one check after the other and each `runs` times, as
 * the server's ledger makes a check's calls: each goes to the model of its role's tier, the
 * requirements are listed without tools and the trace reads the case. No check starts that could
 * outlast TASKCHECK_LIVE_TIMEOUT_MS from the start (V27). Throws before any call when the URL is
 * refused, a price the cap needs is missing or a case is unknown, and refuses to return a text that
 * holds the key.
 */
export async function runTaskLive(
  o: TaskLiveOptions,
  /** Told after each check, in counts only (`TaskEvalDeps.progress`). */
  progress?: (line: string) => void,
  /** The clock the run's deadline is kept on, in ms; Date.now when left out. */
  now: () => number = Date.now,
): Promise<TaskLiveResult> {
  // The project's timeout runs from the test's start, which is now.
  const deadline = now() + TASKCHECK_LIVE_TIMEOUT_MS;
  /** How the provider's calls failed, by the fixed word of the failure. */
  const failures: Record<string, number> = {};
  const senders = liveSenders(o, failures);
  // Whoever built the options, the cap is never run without the prices to keep it.
  requireCheckPrices(o);
  const cases = chosen(loadTaskCases(), o.cases, 'QUALOR_LIVE_TASKCHECK_CASES');
  const converseFor: TaskEvalDeps['converseFor'] = ({ reader, policy, recordCall }) => ({
    providerKey: o.apiKey,
    converse: (call) => {
      const send = (conversation: LlmConversation) =>
        senders[tierOfCall(call.role, null)](conversation, recorder(call.role, recordCall));
      const common = {
        send,
        shouldStop: () => Promise.resolve(false),
        contextWindowTokens: o.contextWindowTokens,
      };
      return converseOverTools(
        call,
        call.role === 'task-trace' ? { ...common, reader, policy } : { ...common, reader: null },
      );
    },
  });
  const report = await runTaskEval(cases, {
    runs: o.runs,
    maxCostUsd: o.maxCostUsd,
    prices: livePrices(o),
    converseFor,
    progress,
    contextWindowTokens: o.contextWindowTokens,
    deadline,
    now,
  });
  return { report, text: taskLiveText(o, report, failures) };
}
