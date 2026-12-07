import { describe, expect, it } from 'vitest';
import { liveEnabled } from '../review/review-live';
import { readTaskLiveEnv, runTaskLive } from './taskcheck-live';

/**
 * Plan TC-6 Task 3: the opt-in evaluation of Task check against a real provider. Never collected
 * by `pnpm test` or CI: vitest.config.ts defines its project (`taskcheck-live`) only when
 * `QUALOR_LIVE_REVIEW_URL` and `QUALOR_LIVE_REVIEW_MODEL` are set, and only `pnpm taskcheck:live`
 * runs it, by hand. It sends the synthetic cases of fixtures/task-check-eval to that provider, with
 * the key of `QUALOR_LIVE_REVIEW_API_KEY` if there is one, and prints aggregates only. It writes to
 * stdout itself: vitest's reporters leave out the console of a test that passes. The cost cap
 * `QUALOR_LIVE_TASKCHECK_MAX_USD` must be set (readTaskLiveEnv); a run it stops early still passes,
 * and its report says it is incomplete, never that the bar is met. So does a run that its project's
 * six hours stop before a check that could outlast them (V27), and a run in which some checks could
 * not be scored (V23); one in which none could fails.
 */
describe.skipIf(!liveEnabled(process.env))(
  'live: Task check on its evaluation set against a real provider',
  () => {
    it('checks the cases and prints aggregates only', async () => {
      const { report, text } = await runTaskLive(readTaskLiveEnv(process.env), (line) => {
        process.stdout.write(`${line}\n`);
      });
      // runTaskLive has already refused a text that holds the key; the report holds no model text.
      process.stdout.write(`\n${text}\n`);
      expect(report.casesRun).toBeGreaterThan(0);
      // Checks that all failed (a key refused, a provider down) give no score: the run fails.
      const unscored = Object.values(report.unscored).reduce((sum, n) => sum + n, 0);
      expect(
        unscored,
        'no check was scored: see the checks not scored and the provider failures above',
      ).toBeLessThan(report.casesRun);
    });
  },
);
