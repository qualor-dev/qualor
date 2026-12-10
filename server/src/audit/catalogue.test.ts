import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { z } from 'zod';
import { AUDIT_ACTIONS, AUDIT_CATALOGUE, urlOrigin, type AuditAction } from './catalogue';

/** A sample id for every id field of the samples below. */
const ID = '0192f5a4-7c1e-7d3a-9b2e-5f1a2c3d4e5f';

const SSO_SAMPLES: Record<string, unknown> = {
  'auth.sign_in': { method: 'oidc', connectionId: ID },
  'auth.password_sign_in_forced': { storedPolicy: 'break_glass_only' },
  'sso.sign_in_failed': { connectionId: ID, protocol: 'saml', reason: 'replayed' },
  'sso.user_provisioned': { connectionId: ID, emailSet: true },
  'sso.identity_linked': { connectionId: ID, method: 'verified_email' },
  'sso.identity_unlinked': { connectionId: ID, byAdmin: false },
  'sso.connection_created': { name: 'Acme', protocol: 'oidc', host: 'idp.example' },
  'sso.connection_updated': { changed: ['clientSecret', 'enabled'] },
  'sso.connection_deleted': {
    name: 'Acme',
    protocol: 'oidc',
    identities: 3,
    managedMemberships: 2,
  },
  'sso.group_mappings_replaced': { count: 4, added: 2, removed: 1 },
  'sso.sign_in_settings_updated': { passwordSignIn: 'break_glass_only', breakGlassUserIds: [ID] },
  'scim_token.created': {
    connectionId: ID,
    name: 'Entra',
    prefix: 'qlr_scim_abc',
    expiresAt: null,
  },
  'scim_token.revoked': { connectionId: ID, name: 'Entra', prefix: 'qlr_scim_abc' },
  'scim.user_created': { scimTokenId: ID, connectionId: ID, linkedExisting: false },
  'scim.user_updated': {
    scimTokenId: ID,
    connectionId: ID,
    changes: [{ field: 'displayName', from: 'A', to: 'B' }],
  },
  'scim.user_deactivated': {
    scimTokenId: ID,
    connectionId: ID,
    sessionsEnded: 2,
    tokensRevoked: 1,
  },
  'scim.user_reactivated': { scimTokenId: ID, connectionId: ID },
  'scim.user_deleted': { scimTokenId: ID, connectionId: ID, sessionsEnded: 0, tokensRevoked: 0 },
  'scim.group_created': {
    scimTokenId: ID,
    connectionId: ID,
    displayName: 'Devs',
    members: 3,
    unknownMembers: 0,
  },
  'scim.group_updated': {
    scimTokenId: ID,
    connectionId: ID,
    displayName: 'Devs',
    membersAdded: 1,
    membersRemoved: 0,
    unknownMembers: 0,
    renamed: false,
  },
  'scim.group_deleted': { scimTokenId: ID, connectionId: ID, displayName: 'Devs', members: 3 },
};

describe('the audit catalogue (rbac-audit.md §8)', () => {
  // The design specs are kept outside the public repository; this parity check runs where they exist.
  it.runIf(existsSync('docs/spec/rbac-audit.md') && existsSync('docs/spec/sso-scim.md'))(
    'names every action of the spec table and no other',
    () => {
      const spec = readFileSync('docs/spec/rbac-audit.md', 'utf8');
      const section = spec.slice(
        spec.indexOf('## 8. The audit catalogue'),
        spec.indexOf('### 8.1 Community'),
      );
      const named = new Set<string>();
      for (const m of section.matchAll(
        /^\|\s*`([a-z_]+\.[a-z_]+(?:\.[a-z_]+)?)`((?:, `\.[a-z_]+`)*)/gm,
      )) {
        const base = m[1]!;
        named.add(base);
        const prefix = base.slice(0, base.indexOf('.'));
        for (const tail of m[2]!.matchAll(/`\.([a-z_]+)`/g)) named.add(`${prefix}.${tail[1]}`);
      }
      for (const m of section.matchAll(/`(project_member\.[a-z_]+)`/g)) named.add(m[1]!);

      // sso-scim.md §15 (4D): the SSO and SCIM additions. Every action there is spelled out in full
      // (no `quality_gate.created`, `.updated`, ... abbreviation), so one broad scan is enough; the
      // wildcard rows (`member.*`, `project_member.*`) never match (the `.[a-z_]+` tail requires a
      // letter or underscore right after the dot, never `*`), so they add nothing already covered.
      const ssoSpec = readFileSync('docs/spec/sso-scim.md', 'utf8');
      const ssoSection = ssoSpec.slice(
        ssoSpec.indexOf('## 15. Audit catalogue additions'),
        ssoSpec.indexOf('## 16. Core API changes'),
      );
      for (const m of ssoSection.matchAll(/`([a-z_]+\.[a-z_]+)`/g)) named.add(m[1]!);

      expect([...named].sort()).toEqual([...AUDIT_ACTIONS].sort());
    },
  );

  it.each(Object.entries(SSO_SAMPLES))('accepts the 4D details of %s', (action, details) => {
    expect(AUDIT_CATALOGUE[action as AuditAction].details.safeParse(details).success).toBe(true);
  });

  it('keeps password sign-in details valid, adds forced, refuses a secret-looking field', () => {
    const d = AUDIT_CATALOGUE['auth.sign_in'].details;
    expect(d.safeParse({ method: 'password' }).success).toBe(true);
    expect(d.safeParse({ method: 'password', forced: true }).success).toBe(true);
    expect(d.safeParse({ method: 'oidc', connectionId: ID, idToken: 'x' }).success).toBe(false);
    expect(
      AUDIT_CATALOGUE['auth.sign_in_failed'].details.safeParse({
        reason: 'password_disabled',
        knownUser: true,
      }).success,
    ).toBe(true);
    expect(
      AUDIT_CATALOGUE['member.added'].details.safeParse({ role: 'member', managedBy: ID }).success,
    ).toBe(true);
    expect(
      AUDIT_CATALOGUE['sso.connection_updated'].details.safeParse({ changed: ['issuer?'] }).success,
    ).toBe(false);
  });

  /** The secret-looking field names the check below catches. */
  const SECRET_NAME = /secret|password|token$|key$|apiKey|cookie|comment$|prompt/i;
  const isIdentifier = (valid: string) => (s: z.ZodType) =>
    s.safeParse(valid).success &&
    !s.safeParse('not an identifier!').success &&
    !s.safeParse('').success &&
    !s.safeParse('x'.repeat(2000)).success;
  /*
   * The (action, field) pairs spec §8 names that match the pattern but cannot hold a secret, each
   * pinned to a schema that proves it: flags, a three-value enum, and public identifiers bound to
   * their formats (an organisation or project key, a rule key). Any other matching pair fails.
   */
  const ALLOWED: Record<string, (schema: z.ZodType) => boolean> = {
    'organization.created.key': isIdentifier('acme'),
    // 0.16 issue #37: the deleted organisation's key, as `organization.created` records it.
    'organization.deleted.key': isIdentifier('acme'),
    'project.created.key': isIdentifier('acme:web'),
    'project.deleted.key': isIdentifier('acme:web'),
    'quality_profile.rule_set.ruleKey': isIdentifier('eslint:no-eval'),
    'quality_profile.rule_reset.ruleKey': isIdentifier('eslint:no-eval'),
    // 0.16 Jira §6.10: the dismissed link's Jira issue key (`QUAL-1`), never a credential.
    'jira_link.dismissed.key': isIdentifier('QUAL-1'),
    'user.created.passwordChangeRequired': (s) => s instanceof z.ZodBoolean,
    'user.updated.passwordReset': (s) => s instanceof z.ZodBoolean,
    'ai.settings_updated.apiKey': (s) =>
      s instanceof z.ZodEnum && [...s.options].sort().join() === 'kept,removed,set',
    // sso-scim.md §10.1: the stored policy name, never a password itself.
    'sso.sign_in_settings_updated.passwordSignIn': (s) =>
      s instanceof z.ZodEnum && [...s.options].sort().join() === 'break_glass_only,everyone',
  };

  function secretNameViolations(catalogue: Record<string, { details: z.ZodType }>): string[] {
    const found: string[] = [];
    for (const [action, entry] of Object.entries(catalogue)) {
      const shape = (entry.details as unknown as { shape?: Record<string, z.ZodType> }).shape ?? {};
      for (const [field, schema] of Object.entries(shape)) {
        if (!SECRET_NAME.test(field)) continue;
        const pair = `${action}.${field}`;
        if (ALLOWED[pair]?.(schema) !== true) found.push(pair);
      }
    }
    return found;
  }

  it('refuses a secret-looking field in any details schema', () => {
    expect(secretNameViolations(AUDIT_CATALOGUE)).toEqual([]);
  });

  it('fails the secret-name check for a new action or a free-text key', () => {
    expect(
      secretNameViolations({
        'thing.created': { details: z.strictObject({ key: z.string() }) },
        'organization.created': { details: z.strictObject({ key: z.string(), name: z.string() }) },
        'user.created': { details: z.strictObject({ passwordChangeRequired: z.string() }) },
      }),
    ).toEqual([
      'thing.created.key',
      'organization.created.key',
      'user.created.passwordChangeRequired',
    ]);
  });

  it.each([
    [
      'user.updated',
      { changes: [{ field: 'password', from: null, to: 'hunter2' }], passwordReset: true },
    ],
    ['project.updated', { changes: [{ field: 'password', from: null, to: 'hunter2' }] }],
    ['quality_profile.updated', { changes: [{ field: 'password', from: null, to: 'hunter2' }] }],
    ['scm_connection.updated', { changed: ['password'] }],
  ] as const)('%s refuses a field outside the spec list (password)', (action, details) => {
    expect(AUDIT_CATALOGUE[action].details.safeParse(details).success).toBe(false);
  });

  it('accepts the spec fields of each change list', () => {
    const one = (field: string) => ({ changes: [{ field, from: 'a', to: 'b' }] });
    for (const field of ['username', 'displayName', 'email', 'active', 'isInstanceAdmin'])
      expect(
        AUDIT_CATALOGUE['user.updated'].details.safeParse({ ...one(field), passwordReset: false })
          .success,
      ).toBe(true);
    for (const field of [
      'name',
      'mainBranchName',
      'newCodeDefinition',
      'qualityGateId',
      'scmConnectionId',
      'scmProjectRef',
    ])
      expect(AUDIT_CATALOGUE['project.updated'].details.safeParse(one(field)).success).toBe(true);
    for (const field of ['name', 'unknownRules'])
      expect(AUDIT_CATALOGUE['quality_profile.updated'].details.safeParse(one(field)).success).toBe(
        true,
      );
    expect(
      AUDIT_CATALOGUE['scm_connection.updated'].details.safeParse({
        changed: ['baseUrl', 'token', 'appId', 'privateKey', 'webhookSecret'],
      }).success,
    ).toBe(true);
  });

  it('bounds an anchor seq to MAX_SAFE_INTEGER', () => {
    const pruned = (throughSeq: string) =>
      AUDIT_CATALOGUE['audit.pruned'].details.safeParse({
        throughSeq,
        throughHash: 'a'.repeat(64),
        deleted: 1,
        cutoff: '2026-01-01T00:00:00.000Z',
      }).success;
    expect(pruned(String(Number.MAX_SAFE_INTEGER))).toBe(true);
    expect(pruned('9007199254740992')).toBe(false);
    expect(pruned('9999999999999999999')).toBe(false);
    expect(pruned('007')).toBe(false);
  });

  it('refuses unknown fields in every details schema (strict objects)', () => {
    for (const action of AUDIT_ACTIONS) {
      const schema = AUDIT_CATALOGUE[action].details;
      expect(schema.safeParse({ password: 'hunter2' }).success, action).toBe(false);
    }
  });

  it('keeps only the origin of a URL', () => {
    expect(urlOrigin('https://hooks.slack.com/services/T0/B0/SECRET?x=1')).toBe(
      'https://hooks.slack.com',
    );
    expect(urlOrigin('https://siem.example:8443/in')).toBe('https://siem.example:8443');
    expect(urlOrigin('https://user:pass@siem.example/in')).toBe('https://siem.example');
  });
});

describe('compliance report events (4E-1 §2.4)', () => {
  it('validates their details', () => {
    expect(
      AUDIT_CATALOGUE['compliance.report.created'].details.safeParse({
        scope: 'project',
        branch: 'main',
      }).success,
    ).toBe(true);
    expect(
      AUDIT_CATALOGUE['compliance.report.downloaded'].details.safeParse({
        format: 'pdf',
        sha256: 'a'.repeat(64),
      }).success,
    ).toBe(true);
    expect(
      AUDIT_CATALOGUE['compliance.report.downloaded'].details.safeParse({
        format: 'doc',
        sha256: 'a'.repeat(64),
      }).success,
    ).toBe(false);
    expect(AUDIT_CATALOGUE['compliance.report.deleted'].target).toBe('compliance_report');
  });
});

describe('Azure Boards link events (Azure DevOps design §7.8)', () => {
  it('records a request as Jira does and a dismissal with its work item id or null', () => {
    const requested = AUDIT_CATALOGUE['boards_link.requested'];
    expect(requested.target).toBe('project');
    for (const [details, ok] of [
      [{ count: 1, kind: 'issue' }, true],
      [{ count: 500, kind: 'vulnerability' }, true],
      [{ count: 0, kind: 'issue' }, false],
      [{ count: 501, kind: 'issue' }, false],
      [{ count: 1.5, kind: 'issue' }, false],
      [{ count: 1, kind: 'epic' }, false],
    ] as const) {
      expect(requested.details.safeParse(details).success, JSON.stringify(details)).toBe(ok);
    }
    const dismissed = AUDIT_CATALOGUE['boards_link.dismissed'];
    expect(dismissed.target).toBe('project');
    for (const [workItemId, ok] of [
      [42, true],
      [null, true],
      [2_147_483_647, true],
      [0, false],
      [2_147_483_648, false],
      [4.2, false],
      ['42', false],
    ] as const) {
      expect(dismissed.details.safeParse({ workItemId }).success, String(workItemId)).toBe(ok);
    }
    expect(dismissed.details.safeParse({}).success).toBe(false);
  });
});

describe('cleanup settings events (issue #38)', () => {
  it('records a project change on the project, with the names of the changed fields only', () => {
    const d = AUDIT_CATALOGUE['project.cleanup_updated'];
    expect(d.target).toBe('project');
    for (const [changed, ok] of [
      [['branchesDays', 'mergeRequestsDays', 'keepBranches'], true],
      [['keepBranches'], true],
      [[], true],
      [['enabled'], false],
      [['branchesDays', 'mergeRequestsDays', 'keepBranches', 'keepBranches'], false],
    ] as const) {
      expect(d.details.safeParse({ changed }).success, JSON.stringify(changed)).toBe(ok);
    }
    expect(d.details.safeParse({ changed: ['keepBranches'], keepBranches: ['x'] }).success).toBe(
      false,
    );
  });

  it('records the server defaults on the cleanup settings, with the names of the changed rules only', () => {
    const d = AUDIT_CATALOGUE['cleanup.settings_updated'];
    expect(d.target).toBe('cleanup_settings');
    for (const [changed, ok] of [
      [['branchesDays', 'mergeRequestsDays'], true],
      [['mergeRequestsDays'], true],
      [['keepBranches'], false],
      [['branchesDays', 'mergeRequestsDays', 'branchesDays'], false],
    ] as const) {
      expect(d.details.safeParse({ changed }).success, JSON.stringify(changed)).toBe(ok);
    }
    expect(d.details.safeParse({ changed: ['branchesDays'], branchesDays: 30 }).success).toBe(
      false,
    );
  });
});

describe('the support bundle event (4E-3b §4)', () => {
  it('names no target and records the source and the size', () => {
    const d = AUDIT_CATALOGUE['support.bundle_downloaded'];
    expect(d.target).toBeNull();
    expect(d.details.safeParse({ source: 'ui', bytes: 1234 }).success).toBe(true);
    expect(d.details.safeParse({ source: 'command', bytes: 1234 }).success).toBe(false);
    expect(d.details.safeParse({ source: 'ui', bytes: -1 }).success).toBe(false);
    expect(d.details.safeParse({ source: 'ui' }).success).toBe(false);
  });
});

describe('automatic fix suggestion events (4E-3a §2)', () => {
  it('records the organisation settings on the organisation', () => {
    const d = AUDIT_CATALOGUE['organization.auto_fix_changed'];
    expect(d.target).toBe('organization');
    expect(
      d.details.safeParse({ enabled: true, minSeverity: 'high', maxPerAnalysis: 10 }).success,
    ).toBe(true);
    expect(
      d.details.safeParse({ enabled: true, minSeverity: 'critical', maxPerAnalysis: 10 }).success,
    ).toBe(false);
    expect(
      d.details.safeParse({ enabled: true, minSeverity: 'high', maxPerAnalysis: 26 }).success,
    ).toBe(false);
    expect(d.details.safeParse({ enabled: true }).success).toBe(false);
  });

  it('records the project opt-out on the project', () => {
    const d = AUDIT_CATALOGUE['project.auto_fix_changed'];
    expect(d.target).toBe('project');
    expect(d.details.safeParse({ enabled: false }).success).toBe(true);
    expect(d.details.safeParse({ enabled: 'no' }).success).toBe(false);
  });
});

describe('AI review events (6I-2)', () => {
  const details = {
    enabled: true,
    scope: 'selected',
    projects: 2,
    consentGiven: true,
    providerHost: 'llm.example:8443',
    model: 'gpt-x',
  };

  it('records the organisation’s AI review on the organisation, with the provider it names', () => {
    const d = AUDIT_CATALOGUE['organization.ai_review_changed'];
    expect(d.target).toBe('organization');
    expect(d.details.safeParse(details).success).toBe(true);
    // Without a provider (a switch-off after it was removed) there is no host and no model.
    expect(
      d.details.safeParse({ ...details, providerHost: null, model: null, consentGiven: false })
        .success,
    ).toBe(true);
    expect(d.details.safeParse({ ...details, scope: 'all', projects: 1_000 }).success).toBe(true);
  });

  it.each([
    ['a scope that is neither', { scope: 'some' }],
    ['a negative project count', { projects: -1 }],
    ['more than 1 000 projects', { projects: 1_001 }],
    ['a fractional project count', { projects: 1.5 }],
    ['the consent as text', { consentGiven: 'yes' }],
    ['a field of its own', { acknowledged: true }],
  ])('refuses %s', (_name, over) => {
    const d = AUDIT_CATALOGUE['organization.ai_review_changed'];
    expect(d.details.safeParse({ ...details, ...over }).success).toBe(false);
  });

  it('refuses details with a field missing', () => {
    const d = AUDIT_CATALOGUE['organization.ai_review_changed'];
    for (const key of Object.keys(details)) {
      const rest = Object.fromEntries(Object.entries(details).filter(([k]) => k !== key));
      expect(d.details.safeParse(rest).success, key).toBe(false);
    }
  });
});

describe('licence policy events (6M §5)', () => {
  const policy = {
    mode: 'denylist',
    forbiddenGroups: ['strong-copyleft'],
    forbidden: ['SSPL-1.0'],
    allowed: ['LGPL-2.1-only'],
    warnUnknown: false,
  };

  it('records the old and the new policy on the organisation', () => {
    const d = AUDIT_CATALOGUE['organization.license_policy_changed'];
    expect(d.target).toBe('organization');
    expect(d.details.safeParse({ before: null, after: policy }).success).toBe(true);
    expect(d.details.safeParse({ before: policy, after: null }).success).toBe(true);
    expect(
      d.details.safeParse({
        before: policy,
        after: { ...policy, mode: 'allowlist', forbidden: Array(500).fill('MIT') },
      }).success,
    ).toBe(true);
    expect(d.details.safeParse({ before: null }).success).toBe(false);
    expect(d.details.safeParse({ before: null, after: { ...policy, mode: 'open' } }).success).toBe(
      false,
    );
    expect(
      d.details.safeParse({ before: null, after: { ...policy, forbiddenGroups: ['permissive'] } })
        .success,
    ).toBe(false);
    expect(
      d.details.safeParse({ before: null, after: { ...policy, allowed: Array(501).fill('MIT') } })
        .success,
    ).toBe(false);
    expect(d.details.safeParse({ before: null, after: { ...policy, extra: 1 } }).success).toBe(
      false,
    );
  });
});

describe('organization token events (0.20)', () => {
  it('validates organization_token.created details and allowed scopes', () => {
    const entry = AUDIT_CATALOGUE['organization_token.created'];
    expect(entry).toBeDefined();
    expect(entry.target).toBe('token');
    expect(
      entry.details.safeParse({
        name: 'team-ci',
        prefix: 'qlr_org_1234',
        scopes: ['read', 'projects:create'],
        expiresAt: null,
      }).success,
    ).toBe(true);
    expect(
      entry.details.safeParse({
        name: 'ci-all',
        prefix: 'qlr_org_1234',
        scopes: ['read', 'projects:create', 'analysis:write'],
        expiresAt: '2027-01-01T00:00:00.000Z',
      }).success,
    ).toBe(true);
    for (const bad of [
      { name: 'team-ci', prefix: 'qlr_org_1234', scopes: [], expiresAt: null },
      { name: 'team-ci', prefix: 'qlr_org_1234', scopes: ['admin'], expiresAt: null },
      { name: 'team-ci', prefix: 'qlr_org_1234', scopes: ['write'], expiresAt: null },
      {
        name: 'team-ci',
        prefix: 'qlr_org_1234',
        scopes: ['read', 'projects:create', 'analysis:write', 'read'],
        expiresAt: null,
      },
      { name: 'team-ci', prefix: 'x'.repeat(17), scopes: ['read'], expiresAt: null },
      { name: 'team-ci', prefix: 'qlr_org_1234', scopes: ['read'], expiresAt: null, secret: 'x' },
    ]) {
      expect(entry.details.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
  });

  it('validates organization_token.revoked details on target token', () => {
    const entry = AUDIT_CATALOGUE['organization_token.revoked'];
    expect(entry).toBeDefined();
    expect(entry.target).toBe('token');
    expect(entry.details.safeParse({ name: 'team-ci', prefix: 'qlr_org_1234' }).success).toBe(true);
    expect(entry.details.safeParse({ name: 'team-ci' }).success).toBe(false);
    expect(
      entry.details.safeParse({ name: 'team-ci', prefix: 'qlr_org_1234', extra: true }).success,
    ).toBe(false);
  });
});
