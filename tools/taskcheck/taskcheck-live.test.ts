import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { PricePair } from '../../server/src/llm/settings';
import { createFakeLlm, type FakeLlm } from '../../server/test/fake-llm';
import { REVIEW_CALL_USAGE, reviewResponder, taskCheckRoleOf } from '../../server/test/review';
import { CHECK_TIME_NEEDED_MS } from './eval';
import { loadTaskCases, type TaskEvalCase } from './eval-set';
import { runTaskLive, TASKCHECK_LIVE_TIMEOUT_MS, type TaskLiveOptions } from './taskcheck-live';

/**
 * Plan TC-6 Task 3: the opt-in live evaluation of Task check (`taskcheck.live.test.ts`), exercised
 * here against the fake LLM only. Nothing in this file contacts a model.
 */

/** USD for a million tokens: of the model, and of the fast model, which lists the requirements. */
const STANDARD: PricePair = {
  inputUsdPerMTok: 3,
  outputUsdPerMTok: 15,
  cachedInputUsdPerMTok: null,
};
const FAST: PricePair = { inputUsdPerMTok: 1, outputUsdPerMTok: 5, cachedInputUsdPerMTok: null };

/** What one scripted call costs at these prices: REVIEW_CALL_USAGE's tokens. */
const callUsd = (p: PricePair): number =>
  (REVIEW_CALL_USAGE.input * p.inputUsdPerMTok + REVIEW_CALL_USAGE.output * p.outputUsdPerMTok) /
  1_000_000;

/** The first case of the set, and the quotes of its truth that the check can read. */
function firstCase(): { c: TaskEvalCase; quotes: string[] } {
  const c = loadTaskCases()[0];
  if (c === undefined) throw new Error('The evaluation set has no case');
  const quotes = c.truth.filter((item) => item.seeded !== 'over_size').map((item) => item.quote);
  return { c, quotes };
}

/** One call of the check, answered: each quote listed, then each requirement traced as not found. */
const answers = (quotes: readonly string[]) =>
  reviewResponder({
    'task-requirements': JSON.stringify({
      requirements: quotes.map((quote, i) => ({ text: `MODEL-TEXT ${i + 1}`, quote })),
    }),
    'task-trace': JSON.stringify({
      rows: quotes.map((_, i) => ({
        id: `r${i + 1}`,
        status: 'not_found',
        code: [],
        tests: [],
        reason: 'MODEL-REASON',
      })),
      outside: [],
    }),
  });

describe('runTaskLive against the fake LLM', () => {
  // A fake of its own for each test: what a test enqueued and the check did not ask for must not
  // answer the next test's calls.
  let fake: FakeLlm;
  beforeEach(async () => {
    fake = await createFakeLlm();
  });
  afterEach(async () => {
    await fake.close();
  });

  const options = (c: TaskEvalCase, over: Partial<TaskLiveOptions> = {}): TaskLiveOptions => ({
    url: fake.openAiBaseUrl,
    model: 'fake-model',
    kind: 'openai',
    api: 'chat_completions',
    apiKey: fake.apiKey,
    auth: 'bearer',
    workspaceId: null,
    runs: 1,
    cases: [c.id],
    strongModel: null,
    fastModel: 'fake-fast-model',
    prices: STANDARD,
    strongPrices: null,
    fastPrices: FAST,
    contextWindowTokens: null,
    maxCostUsd: 5,
    ...over,
  });

  it('checks the chosen case as the server does: the requirements on the fast model without tools, the trace with them', async () => {
    const { c, quotes } = firstCase();
    // Every quote is listed: at most 20 requirements are checked in one run.
    expect(quotes.length).toBeGreaterThan(0);
    expect(quotes.length).toBeLessThanOrEqual(20);
    fake.enqueue(answers(quotes), answers(quotes));
    const progress: string[] = [];

    const { report, text } = await runTaskLive(options(c), (line) => progress.push(line));

    expect(report).toMatchObject({
      complete: true,
      casesRun: 1,
      casesTotal: 1,
      stopReason: null,
      quoteDropped: 0,
    });
    expect(report.truthMissed).toEqual({ missed: 0, total: quotes.length });
    expect(report.testedRows).toEqual({ right: 0, total: 0 });
    // Two calls, each to the model of its role's tier, with the key as a bearer token; only the
    // trace reads the case, with the review's three read-only tools.
    expect(fake.requests.map(taskCheckRoleOf)).toEqual(['task-requirements', 'task-trace']);
    const [listing, trace] = fake.requests.map(
      (request) => request.json as { model: string; tools?: { function: { name: string } }[] },
    );
    expect(listing?.model).toBe('fake-fast-model');
    expect(listing?.tools ?? []).toEqual([]);
    expect(trace?.model).toBe('fake-model');
    expect((trace?.tools ?? []).map((tool) => tool.function.name)).toEqual([
      'read_file',
      'grep',
      'list_files',
    ]);
    for (const request of fake.requests) {
      expect(request.headers.authorization).toBe(`Bearer ${fake.apiKey}`);
    }
    // Each call is priced at the prices of its model.
    expect(report.costPerCheckUsd.p50).toBeCloseTo(callUsd(FAST) + callUsd(STANDARD), 10);
    expect(progress).toEqual([
      expect.stringMatching(/^checked 1 of 1: 2,200 tokens, 2 model calls/),
    ]);
    // Aggregates only: the models, the scores; no key, no line of the case, nothing the model said.
    expect(text).toContain('model: fake-model (openai), strong fake-model, fast fake-fast-model');
    expect(text).toContain('complete: 1 of 1 cases');
    for (const forbidden of [fake.apiKey, 'MODEL-', c.id, ...quotes]) {
      expect(text, forbidden).not.toContain(forbidden);
    }
  });

  it('starts no check once the cost has reached the cap, and the report says it is incomplete', async () => {
    const { c, quotes } = firstCase();
    fake.enqueue(...Array.from({ length: 4 }, () => answers(quotes)));

    // One check costs more than the cap: the second does not start.
    const { report, text } = await runTaskLive(options(c, { runs: 2, maxCostUsd: 0.001 }));

    expect(report).toMatchObject({
      complete: false,
      casesRun: 1,
      casesTotal: 2,
      stopReason: 'cost_cap',
      verdict: 'incomplete',
    });
    expect(fake.requests).toHaveLength(2);
    expect(text).toContain(
      'incomplete: 1 of 2 cases, stopped: the cost so far reached the cost cap',
    );
    expect(text).not.toContain('meets the bar');
  });

  it('keeps to the time of its project: no check starts that could outlast it, and the report prints (V27)', async () => {
    const { c, quotes } = firstCase();
    fake.enqueue(...Array.from({ length: 4 }, () => answers(quotes)));
    let clock = 1_000;

    // After the first check, a millisecond less than one check's time is left of the six hours.
    const { report, text } = await runTaskLive(
      options(c, { runs: 2 }),
      () => {
        clock += TASKCHECK_LIVE_TIMEOUT_MS - CHECK_TIME_NEEDED_MS + 1;
      },
      () => clock,
    );

    expect(report).toMatchObject({
      complete: false,
      casesRun: 1,
      casesTotal: 2,
      stopReason: 'time_limit',
      verdict: 'incomplete',
    });
    expect(fake.requests).toHaveLength(2);
    expect(text).toContain(
      'incomplete: 1 of 2 cases, stopped: the time left before the time limit was less than one check may take',
    );
    expect(text).not.toContain('meets the bar');
  });

  it('refuses, before any call, a cap whose prices leave a model the check calls unpriced', async () => {
    const { c } = firstCase();

    await expect(runTaskLive(options(c, { fastPrices: null }))).rejects.toThrow(
      /QUALOR_LIVE_REVIEW_FAST_PRICE_IN and _OUT/,
    );
    await expect(runTaskLive(options(c, { prices: null }))).rejects.toThrow(
      /QUALOR_LIVE_REVIEW_PRICE_IN and _OUT/,
    );
    await expect(runTaskLive(options(c, { cases: ['no-such-case'] }))).rejects.toThrow(
      /QUALOR_LIVE_TASKCHECK_CASES names no such case: no-such-case/,
    );
    expect(fake.requests).toHaveLength(0);
    // The strong model, which the check never calls, needs no prices.
    fake.enqueue(...Array.from({ length: 2 }, () => answers(firstCase().quotes)));
    const strong = await runTaskLive(options(c, { strongModel: 'fake-strong-model' }));
    expect(strong.report.complete).toBe(true);
  });

  it('counts a check the provider fails, goes on, and prints the failure by its word (V23)', async () => {
    const { c, quotes } = firstCase();
    fake.enqueue(
      { status: 401, body: { error: { message: 'MODEL-ERROR bad key' } } },
      answers(quotes),
      answers(quotes),
    );

    const { report, text } = await runTaskLive(options(c, { runs: 2 }));

    expect(report).toMatchObject({
      complete: false,
      casesRun: 2,
      casesTotal: 2,
      stopReason: null,
      verdict: 'incomplete',
    });
    expect(report.unscored).toEqual({ 'failed:provider_error': 1 });
    // The first check failed at its first call; the second was made whole and scored.
    expect(fake.requests).toHaveLength(3);
    expect(report.truthMissed).toEqual({ missed: quotes.length, total: 2 * quotes.length });
    expect(text).toContain('incomplete: 2 of 2 cases');
    expect(text).toContain('checks not scored: 1 (failed:provider_error 1)');
    expect(text).toContain('provider failures: refused_key 1');
    expect(text).not.toContain('MODEL-');
  });
});
