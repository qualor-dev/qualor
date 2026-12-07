import { describe, expect, it } from 'vitest';
import {
  DEFAULT_LLM_SETTINGS,
  storedLlmSettingsSchema,
  type OrgLlmSettings,
  type StoredLlmSettings,
  type StoredProvider,
} from '../llm/settings';
import { defaultTaskCheck, type TaskCheckSettings } from '../review/schema';
import type { ReviewSettings } from '../review/settings';
import { joinedSources, taskCheckActive, taskCheckNotice, taskCheckOf } from './settings';

const ORG = '00000000-0000-7000-8000-000000000001';
const PROJECT = '00000000-0000-7000-8000-0000000000a1';
const USER = '00000000-0000-7000-8000-0000000000b1';
const CONNECTION = '00000000-0000-7000-8000-0000000000c1';

const PROVIDER: StoredProvider = {
  kind: 'openai',
  baseUrl: 'https://api.openai.com/v1',
  model: 'gpt-x',
  strongModel: null,
  fastModel: null,
  auth: 'bearer',
  jsonMode: 'json_object',
  maxTokensField: 'max_tokens',
  temperature: null,
  api: 'chat_completions',
  workspaceId: null,
  timeoutSeconds: 60,
  contextWindowTokens: null,
  apiKeyEnc: null,
};

const CONSENT = {
  providerUrl: 'https://api.openai.com/v1',
  providerHost: 'api.openai.com',
  model: 'gpt-x',
  userId: USER,
  at: '2027-01-01T00:00:00.000Z',
};

const REVIEW_ON: ReviewSettings = {
  enabled: true,
  scope: 'selected',
  projectIds: [PROJECT],
  budgets: {
    tokensPerDay: 2_000_000,
    costPerDayUsd: null,
    perProjectTokensPerDay: null,
    maxTokensPerReview: 300_000,
  },
  consent: CONSENT,
  taskCheck: defaultTaskCheck(),
};

const ORG_ON: OrgLlmSettings = {
  enabled: true,
  features: { explain: false, triage: false, fix: false },
  excludedProjectIds: [],
  autoFix: { enabled: false, minSeverity: 'high', maxPerAnalysis: 10 },
  autoFixDisabledProjectIds: [],
  review: REVIEW_ON,
};

const settingsWith = (
  taskCheck: Partial<TaskCheckSettings> = {},
  review: Partial<ReviewSettings> = {},
  provider: StoredProvider | null = PROVIDER,
): StoredLlmSettings => ({
  ...DEFAULT_LLM_SETTINGS,
  provider,
  organizations: {
    [ORG]: {
      ...ORG_ON,
      review: { ...REVIEW_ON, ...review, taskCheck: { ...defaultTaskCheck(), ...taskCheck } },
    },
  },
});

const mapped = { id: PROJECT, organizationId: ORG, scmConnectionId: CONNECTION };

describe('taskCheckOf', () => {
  it('an old settings row without taskCheck parses with Task check off', () => {
    const oldReview: Partial<ReviewSettings> = { ...REVIEW_ON };
    delete oldReview.taskCheck;
    const stored = {
      ...DEFAULT_LLM_SETTINGS,
      organizations: { [ORG]: { ...ORG_ON, review: oldReview } },
    };
    const parsed = storedLlmSettingsSchema.parse(stored);
    expect(taskCheckOf(parsed, ORG)).toEqual(defaultTaskCheck());
    expect(taskCheckOf(DEFAULT_LLM_SETTINGS, ORG)).toEqual(defaultTaskCheck());
  });
});

describe('taskCheckActive', () => {
  const ON = { enabled: true, consent: CONSENT };

  it('passes AI review’s reason through, then reports task_check_off and task_check_consent, else active', () => {
    expect(taskCheckActive(settingsWith(ON, {}, null), mapped)).toEqual({
      active: false,
      reason: 'no_provider',
    });
    expect(taskCheckActive(settingsWith(ON, { enabled: false }), mapped)).toEqual({
      active: false,
      reason: 'review_disabled',
    });
    expect(taskCheckActive(settingsWith(ON), { ...mapped, scmConnectionId: null })).toEqual({
      active: false,
      reason: 'not_mapped',
    });
    expect(taskCheckActive(settingsWith({ consent: CONSENT }), mapped)).toEqual({
      active: false,
      reason: 'task_check_off',
    });
    expect(taskCheckActive(settingsWith({ enabled: true }), mapped)).toEqual({
      active: false,
      reason: 'task_check_consent',
    });
    expect(taskCheckActive(settingsWith(ON), mapped)).toEqual({ active: true });
  });

  it('the Task check consent is outdated by a provider URL, host, model or models change and not by contextWindowTokens', () => {
    const verdict = (provider: StoredProvider) =>
      taskCheckActive(settingsWith(ON, { consent: null }, provider), mapped);
    // AI review's own consent is null here, so only compare the Task check consent directly.
    const outdated = (over: Partial<StoredProvider>) =>
      taskCheckActive(settingsWith(ON, { consent: CONSENT }, { ...PROVIDER, ...over }), mapped);
    expect(verdict(PROVIDER)).toEqual({ active: false, reason: 'consent_outdated' });
    expect(outdated({})).toEqual({ active: true });
    expect(outdated({ contextWindowTokens: 8_000 })).toEqual({ active: true });
    for (const over of [
      { baseUrl: 'https://api.openai.com/tenant/v1' },
      { baseUrl: 'https://other.example/v1' },
      { model: 'other' },
      { fastModel: 'gpt-x-mini' },
      { strongModel: 'gpt-x-big' },
    ]) {
      // Task check's own consent only: AI review's consent is the one matching the new provider.
      const provider = { ...PROVIDER, ...over };
      const url = over.baseUrl ?? PROVIDER.baseUrl;
      const host = new URL(url).host;
      const model = over.model ?? PROVIDER.model;
      const models = [...new Set([model, over.fastModel, over.strongModel])]
        .filter((name): name is string => typeof name === 'string')
        .sort();
      const reviewConsent = { ...CONSENT, providerUrl: url, providerHost: host, model, models };
      const settings = settingsWith(ON, { consent: reviewConsent }, provider);
      expect(taskCheckActive(settings, mapped), JSON.stringify(over)).toEqual({
        active: false,
        reason: 'task_check_consent',
      });
    }
  });
});

describe('joinedSources', () => {
  it('joins one, two and three names', () => {
    expect(joinedSources(['GitHub'])).toBe('GitHub');
    expect(joinedSources(['GitHub', 'Jira'])).toBe('GitHub and Jira');
    expect(joinedSources(['GitHub', 'GitLab', 'Jira'])).toBe('GitHub, GitLab and Jira');
  });
});

describe('taskCheckNotice', () => {
  it('reads word for word', () => {
    expect(
      taskCheckNotice({
        host: 'llm.acme.example',
        models: ['large-1', 'small-1'],
        sources: ['GitHub', 'Jira'],
        organizationName: 'Acme',
      }),
    ).toBe(
      "Task check sends the title and description of the task linked to a merge request to llm.acme.example (large-1, small-1), with the code AI review already sends. Qualor reads the task from GitHub and Jira with Acme's connections. It does not read comments or attachments. Keys, tokens and labelled secrets in the text are masked.",
    );
  });

  it('leaves the sources out when there are none', () => {
    expect(
      taskCheckNotice({
        host: 'llm.acme.example',
        models: ['large-1'],
        sources: [],
        organizationName: 'Acme',
      }),
    ).toBe(
      "Task check sends the title and description of the task linked to a merge request to llm.acme.example (large-1), with the code AI review already sends. Qualor reads the task with Acme's connections. It does not read comments or attachments. Keys, tokens and labelled secrets in the text are masked.",
    );
  });
});
