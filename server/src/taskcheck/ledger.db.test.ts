import { asc, eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { testConfig } from '../../test/config';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { createFakeLlm, openAiAnswer, openAiToolCalls, type FakeLlm } from '../../test/fake-llm';
import { configuredProvider } from '../../test/llm';
import { memorySnapshot } from '../../test/review';
import type { Config } from '../config';
import { first } from '../db/rows';
import { analyses, branches, llmRequests, organizations, projects, taskChecks } from '../db/schema';
import { createLlmRuntime, type LlmRuntime } from '../llm/job';
import { DEFAULT_LLM_SETTINGS, type StoredLlmSettings } from '../llm/settings';
import type { WorkerLogger } from '../queue/worker';
import { newNonce } from '../review/envelope';
import { MaskedFiles } from '../review/masked-files';
import { Masker } from '../review/masker';
import { parseInternalHosts } from '../scm/url';
import { newToolPolicy, type RoleCall } from '../review/tool-conversation';
import { CheckLedger } from './ledger';
import { TEXT_NOT_KEPT } from './prompts';
import { listRequirements } from './requirements';
import { startTaskCheck, writeCheckSpend } from './runs';

const PRICING = {
  inputUsdPerMTok: 3,
  outputUsdPerMTok: 15,
  cachedInputUsdPerMTok: null,
  strong: null,
  fast: { inputUsdPerMTok: 1, outputUsdPerMTok: 5, cachedInputUsdPerMTok: null },
};

describe('the check ledger', () => {
  let t: TestDatabase;
  let projectId: string;
  let fake: FakeLlm;
  let config: Config;
  let runtime: LlmRuntime;
  let checkId: string;

  beforeAll(async () => {
    t = await createTestDatabase();
    const organizationId = first(
      await t.db.insert(organizations).values({ key: 'ledger', name: 'Ledger' }).returning(),
    ).id;
    projectId = first(
      await t.db.insert(projects).values({ organizationId, key: 'l/api', name: 'api' }).returning(),
    ).id;
  });
  afterAll(async () => {
    await t.close();
  });
  beforeEach(async () => {
    fake = await createFakeLlm();
    config = testConfig({ llmInternalHosts: parseInternalHosts(fake.host) });
    runtime = createLlmRuntime();
    const branchId = first(
      await t.db
        .insert(branches)
        .values({ projectId, kind: 'merge_request', name: '7' })
        .returning(),
    ).id;
    const analysisId = first(await t.db.insert(analyses).values({ projectId }).returning()).id;
    checkId = first(
      await t.db
        .insert(taskChecks)
        .values({ projectId, branchId, analysisId, status: 'waiting' })
        .returning(),
    ).id;
  });
  afterEach(async () => {
    await fake.close();
    await t.db.delete(llmRequests);
    await t.db.delete(taskChecks);
    await t.db.delete(branches);
  });

  const call = (role: RoleCall['role']): RoleCall => ({
    role,
    user: 'The data',
    nonce: newNonce(),
    tokenBudget: 1_000_000,
    accept: () => true,
  });

  it('every call is a task-check row of llm_requests, and the spend lands on the check', async () => {
    const startedAt = await startTaskCheck(t.db, checkId, 'a'.repeat(40));
    if (startedAt === null) throw new Error('The check did not start');
    const lines: { data: Record<string, unknown>; message: string }[] = [];
    const logger = {
      info: (data: Record<string, unknown>, message: string) => void lines.push({ data, message }),
      warn: () => undefined,
      error: () => undefined,
    } as unknown as WorkerLogger;
    const provider = { ...configuredProvider(config.secretKey, fake), fastModel: 'fake-fast' };
    const settings: StoredLlmSettings = {
      ...DEFAULT_LLM_SETTINGS,
      provider,
      pricing: PRICING,
      storePrompts: true,
    };
    const ledger = new CheckLedger({
      db: t.db,
      config,
      runtime,
      settings,
      provider,
      projectId,
      checkId,
      signal: new AbortController().signal,
      logger,
    });
    const masker = new Masker();
    try {
      const reader = memorySnapshot({ files: { 'a.ts': 'const a = 1;\n' } });
      const policy = newToolPolicy({
        excludePaths: [],
        masked: new MaskedFiles(reader, { masker }),
        masker,
      });
      // The reader and the policy are in the io of both roles: only the trace may use them.
      const converse = ledger.converseFor({
        reader,
        policy,
        shouldStop: () => Promise.resolve(false),
        scm: 'github',
        contextWindowTokens: null,
        contextRedactions: 3,
      });
      const turn = (usage: [number, number]) => ({
        prompt_tokens: usage[0],
        completion_tokens: usage[1],
      });
      fake.enqueue(
        { status: 200, body: openAiAnswer('{"requirements":[]}', { usage: turn([1_000, 100]) }) },
        {
          status: 200,
          body: openAiToolCalls([{ id: 'c1', name: 'read_file', arguments: { path: 'a.ts' } }], {
            usage: turn([2_000, 200]),
          }),
        },
        { status: 200, body: openAiAnswer('{"rows":[]}', { usage: turn([3_000, 300]) }) },
      );
      const listed = await converse(call('task-requirements'));
      const traced = await converse(call('task-trace'));
      expect(listed).toMatchObject({ kind: 'answer', toolCalls: 0 });
      expect(traced).toMatchObject({ kind: 'answer', toolCalls: 1 });
      // The listing has no tools, whatever the io holds; the trace has them.
      expect(fake.requests[0]?.json).not.toHaveProperty('tools');
      expect(fake.requests[1]?.json).toHaveProperty('tools');
    } finally {
      await masker.close();
    }
    const stored = await t.db.select().from(llmRequests).orderBy(asc(llmRequests.createdAt));
    expect(stored).toHaveLength(3);
    expect(stored.map((row) => row.feature)).toEqual(['task-check', 'task-check', 'task-check']);
    // The tier of each role: the listing runs on the fast model, the trace on the standard one.
    // The context's 3 redactions go with the trace's first call; the listing's task text is not that context.
    expect(stored.map((row) => row.redactions)).toEqual([0, 3, 0]);
    expect(stored.map((row) => row.model)).toEqual(['fake-fast', 'fake-model', 'fake-model']);
    expect(stored.map((row) => row.costMicroUsd)).toEqual([1_500, 9_000, 13_500]);
    // The stored prompt names the check, and so does the log line of each call.
    for (const row of stored) expect(row.prompt).toMatchObject({ checkId });
    expect(lines.map((line) => line.message)).toEqual(Array(3).fill('Task check call finished'));
    expect(lines.map((line) => line.data['checkId'])).toEqual([checkId, checkId, checkId]);

    expect(ledger.spend()).toEqual({
      modelCalls: 3,
      toolCalls: 1,
      inputTokens: 6_000,
      outputTokens: 600,
      costMicroUsd: 24_000,
    });
    const row = async () =>
      first(await t.db.select().from(taskChecks).where(eq(taskChecks.id, checkId)));
    // The spend is written only on the start of the check that made it.
    const earlier = new Date(startedAt.getTime() - 1_000);
    await writeCheckSpend(t.db, { id: checkId, startedAt: earlier }, ledger);
    expect(await row()).toMatchObject({ modelCalls: 0, providerHost: null });
    await writeCheckSpend(t.db, { id: checkId, startedAt }, ledger);
    expect(await row()).toMatchObject({
      modelCalls: 3,
      toolCalls: 1,
      inputTokens: 6_000,
      outputTokens: 600,
      costMicroUsd: 24_000,
    });
  });

  it('a kept prompt of the requirements call shows the task without its text', async () => {
    const provider = configuredProvider(config.secretKey, fake);
    const ledger = new CheckLedger({
      db: t.db,
      config,
      runtime,
      settings: { ...DEFAULT_LLM_SETTINGS, provider, storePrompts: true },
      provider,
      projectId,
      checkId,
      signal: new AbortController().signal,
      logger: {
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
      } as unknown as WorkerLogger,
    });
    const converse = ledger.converseFor({
      reader: null,
      policy: null,
      shouldStop: () => Promise.resolve(false),
      scm: 'github',
      contextWindowTokens: null,
      contextRedactions: 0,
    });
    const body = 'Export the cart as CSV with one row per line item';
    // An answer that cannot be read is asked for again: both calls keep their prompt.
    fake.say('not the answer', '{"requirements":[]}');
    const listed = await listRequirements({
      tasks: [
        {
          key: 'acme/shop#12',
          title: 'CSV export',
          text: body,
          sha256: 'a'.repeat(64),
          source: 'task',
        },
      ],
      previous: null,
      ids: null,
      previousShas: new Map(),
      converse,
      tokenBudget: 100_000,
      providerKey: null,
      deadline: Date.now() + 60_000,
    });
    expect(listed).toMatchObject({ kind: 'listed' });
    // The provider is sent the text, as the check needs it.
    expect(fake.requests).toHaveLength(2);
    expect(JSON.stringify(fake.requests[0]?.json)).toContain(body);
    // No kept prompt holds it: the title stays, and a placeholder stands for the text.
    const stored = await t.db.select().from(llmRequests).orderBy(asc(llmRequests.createdAt));
    expect(stored).toHaveLength(2);
    for (const row of stored) {
      const prompt = JSON.stringify(row.prompt);
      expect(prompt).not.toContain(body);
      expect(prompt).toContain('CSV export');
      expect(prompt).toContain(TEXT_NOT_KEPT);
    }
  });

  it('without prices the cost is not known', async () => {
    const provider = configuredProvider(config.secretKey, fake);
    const ledger = new CheckLedger({
      db: t.db,
      config,
      runtime,
      settings: { ...DEFAULT_LLM_SETTINGS, provider, pricing: null },
      provider,
      projectId,
      checkId,
      signal: new AbortController().signal,
      logger: {
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
      } as unknown as WorkerLogger,
    });
    const converse = ledger.converseFor({
      reader: null,
      policy: null,
      shouldStop: () => Promise.resolve(false),
      scm: 'gitlab',
      contextWindowTokens: null,
      contextRedactions: 3,
    });
    fake.say('{"requirements":[]}');
    await converse(call('task-requirements'));
    expect(ledger.spend()).toMatchObject({ modelCalls: 1, costMicroUsd: null });
  });
});
