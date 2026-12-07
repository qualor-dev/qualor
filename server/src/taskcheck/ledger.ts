import type { ScmProvider } from '@qualor/shared';
import { eq } from 'drizzle-orm';
import type { Config } from '../config';
import type { Executor } from '../db/client';
import { taskChecks } from '../db/schema';
import { costOf, type LlmRuntime } from '../llm/job';
import { LlmError, type LlmConversation, type LlmTurn } from '../llm/providers';
import { pricingFor, type StoredLlmSettings, type StoredProvider } from '../llm/settings';
import type { WorkerLogger } from '../queue/worker';
import { modelFor, tierOfCall } from '../review/model-tiers';
import type { SnapshotReader } from '../review/snapshot-reader';
import { converseOverTools } from '../review/tool-conversation';
import type { ToolPolicy } from '../review/tools';
import {
  RedactionTally,
  reviewCallSettings,
  reviewSender,
  TASK_CHECK_FEATURE,
} from '../review/usage';
import { TASK_CHECK_PROMPT_VERSION } from './prompts';
import type { Converse } from './requirements';

/** What a check has spent, as `task_checks` keeps it. */
export interface CheckSpend {
  modelCalls: number;
  toolCalls: number;
  inputTokens: number;
  outputTokens: number;
  /** Estimated; null when no prices are set. */
  costMicroUsd: number | null;
}

/**
 * A kept prompt's view of a conversation: its first message, the call's data, shown as `user` (a
 * call's `keptUser`). Every call of the conversation sends that message first.
 */
const firstMessageAs =
  (user: string) =>
  (conversation: LlmConversation): LlmConversation => ({
    ...conversation,
    messages: conversation.messages.map((message, index) =>
      index === 0 && message.role === 'user' ? { ...message, text: user } : message,
    ),
  });

/**
 * The calls of one task check: every conversation goes through `reviewSender` as rows of the
 * `task-check` feature, named by the check, each costed at the prices of its role's model, and
 * what they spend is summed for the check (the reply engine's pattern). The model of a role is
 * that of its tier (`tierOfCall`), so the two roles may run on different models. A kept prompt
 * shows a call's `keptUser` in place of its first message, so it holds no task text (design §7.7).
 */
export class CheckLedger {
  private modelCalls = 0;
  private toolCalls = 0;
  private inputTokens = 0;
  private outputTokens = 0;
  private cost = 0;

  constructor(
    private readonly deps: {
      db: Executor;
      config: Pick<Config, 'secretKey' | 'llmInternalHosts'>;
      runtime: Pick<LlmRuntime, 'circuit'>;
      settings: StoredLlmSettings;
      provider: StoredProvider;
      projectId: string;
      checkId: string;
      /** The server is stopping: gives up the call in flight. */
      signal: AbortSignal;
      logger: WorkerLogger;
    },
  ) {}

  /**
   * The check's conversations: each is its own sender and redaction tally. The requirements are
   * listed without tools whatever `io` holds; the trace reads the repository with the reader and
   * policy of `io`, when it has them.
   */
  converseFor(io: {
    reader: SnapshotReader | null;
    policy: ToolPolicy | null;
    shouldStop: () => Promise<boolean>;
    scm: ScmProvider;
    contextWindowTokens: number | null;
    /** The secrets masked in the context the trace is sent: they go with its first message. */
    contextRedactions: number;
  }): Converse {
    const { deps } = this;
    return async (call) => {
      const tier = tierOfCall(call.role, null);
      const pricing = pricingFor(deps.settings.pricing, deps.provider, tier);
      const tally = new RedactionTally();
      if (call.role === 'task-trace') tally.add(io.contextRedactions);
      const send = reviewSender({
        db: deps.db,
        runtime: deps.runtime,
        config: deps.config,
        settings: reviewCallSettings(deps.settings),
        model: modelFor(deps.provider, tier),
        pricing,
        feature: TASK_CHECK_FEATURE,
        source: { projectId: deps.projectId, promptKey: deps.checkId },
        promptVersion: TASK_CHECK_PROMPT_VERSION,
        redactions: tally,
        logger: deps.logger,
        signal: deps.signal,
        ...(call.keptUser === undefined ? {} : { kept: firstMessageAs(call.keptUser) }),
      });
      const counted = async (conversation: LlmConversation): Promise<LlmTurn> => {
        try {
          const turn = await send(conversation);
          this.modelCalls += 1;
          this.cost += costOf(pricing, turn.usage) ?? 0;
          return turn;
        } catch (err) {
          // A call the provider answered, or failed, was made; one the stopping server cut was not.
          if (err instanceof LlmError) this.modelCalls += 1;
          throw err;
        }
      };
      const common = {
        send: counted,
        shouldStop: io.shouldStop,
        signal: deps.signal,
        contextWindowTokens: io.contextWindowTokens,
      };
      const { reader, policy } = io;
      const result = await converseOverTools(
        { ...call, scm: io.scm },
        call.role === 'task-trace' && reader !== null && policy !== null
          ? { ...common, reader, policy, onToolRedactions: (count) => tally.add(count) }
          : { ...common, reader: null },
      );
      // Whichever way it ended, what it spent is the check's.
      this.inputTokens += result.inputTokens;
      this.outputTokens += result.outputTokens;
      this.toolCalls += result.toolCalls;
      return result;
    };
  }

  spend(): CheckSpend {
    return {
      modelCalls: this.modelCalls,
      toolCalls: this.toolCalls,
      inputTokens: this.inputTokens,
      outputTokens: this.outputTokens,
      costMicroUsd: this.deps.settings.pricing === null ? null : this.cost,
    };
  }

  /**
   * What the check has spent, as its row's columns, and where its calls went once it made one: the
   * provider's host and its configured model, as a review run names them (job-spend.ts), whichever
   * tier each role ran on.
   */
  spendColumns(): CheckSpend & { providerHost?: string; model?: string } {
    const spend = this.spend();
    if (spend.modelCalls === 0) return spend;
    const { provider } = this.deps;
    return { ...spend, providerHost: new URL(provider.baseUrl).host, model: provider.model };
  }

  /** Writes what the check has spent on its row (`spendColumns`). */
  async writeSpend(tx: Executor): Promise<void> {
    await tx
      .update(taskChecks)
      .set(this.spendColumns())
      .where(eq(taskChecks.id, this.deps.checkId));
  }
}
