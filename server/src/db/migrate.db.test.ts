import { randomUUID } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { MIGRATIONS_DIR } from '../../test/paths';
import { pendingMigrations, readinessCheck, runMigrations } from './migrate';

/** How many migrations the journal lists (what an empty database has pending). */
function journalLength(): number {
  const journalPath = path.join(MIGRATIONS_DIR, 'meta', '_journal.json');
  return (JSON.parse(readFileSync(journalPath, 'utf8')) as { entries: unknown[] }).entries.length;
}

/** A copy of the migrations folder whose journal stops after the first `count` migrations. */
function migrationsUpTo(count: number): { dir: string; remove: () => void } {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-migrations-'));
  cpSync(MIGRATIONS_DIR, dir, { recursive: true });
  const journalPath = path.join(dir, 'meta', '_journal.json');
  const journal = JSON.parse(readFileSync(journalPath, 'utf8')) as { entries: unknown[] };
  writeFileSync(
    journalPath,
    JSON.stringify({ ...journal, entries: journal.entries.slice(0, count) }),
  );
  return { dir, remove: () => rmSync(dir, { recursive: true, force: true }) };
}

/** An `llm_requests` row of the given feature (the 0016 and 0017 tests insert them before and after). */
function insertLlmRequest(db: TestDatabase, org: string, project: string, feature: string) {
  return db.pool.query(
    `INSERT INTO llm_requests (id, organization_id, project_id, feature, cache_key, provider,
       provider_host, model, prompt_version, input_sha256, input_bytes, fields)
     VALUES ($1, $2, $3, $4, $5, 'openai', 'api.example.com', 'm', $6, $7, 10, '{rule}')`,
    [randomUUID(), org, project, feature, 'a'.repeat(64), `${feature}.v1`, 'b'.repeat(64)],
  );
}

describe('runMigrations / pendingMigrations', () => {
  let t: TestDatabase | undefined;
  afterEach(async () => {
    await t?.close();
    t = undefined;
  });

  it('counts every migration as pending on an empty database, then none', async () => {
    t = await createTestDatabase({ migrated: false });
    // 0000_extensions, 0001_init, 0002_analyses_scm_context (scm.md §7),
    // 0003_scm_connections_github_app (github.md §2.5), 0004_llm_requests (llm.md §11.1, DM-1),
    // 0005_rbac_audit (rbac-audit.md §7, approved 2026-09-27),
    // 0006_sso_scim (sso-scim.md §13, approved 2026-09-28),
    // 0007_compliance_reports (4E-1 §1), 0008_branch_dependencies (6M §4), 0009_mail (E1 spec,
    // approved 2026-10-13), 0010_account_tokens (mail E2 A1, 2026-10-13), 0011_notifications
    // (mail E3 N8, 2026-10-13), 0012_issues_confidence (6B-C# engine spec R-9, approved
    // 2026-10-15), 0013_oauth (phase 6N, OAuth clients, requests, grants and tokens),
    // 0014_chat_webhooks (phase 6G, Slack and Teams webhooks), 0015_review_snapshots (phase 6I-2,
    // the repository snapshots of the AI review), 0016_review_runs (phase 6I-3, the review runs
    // and the AI findings), 0017_review_replies (phase 6I-4, the replies ledger), 0018_rule_scope
    // (0.13, a rule's scope and its profile override), 0019_onboarding (the onboarding runs and the
    // GitLab CI-setup setting), 0020_versions (0.15, the released versions of a project, their
    // dependencies and the vulnerability settings), 0021_vulndb (0.15, the vulnerability database,
    // its matches and the vulnerabilities of branches and versions), 0022_vulnerability_decisions
    // (0.15, the decisions on vulnerabilities and the checks of their targets),
    // 0023_vulnerability_priority (0.15, the KEV and EPSS tables), 0024_vulnerability_alerts (0.15, the watch flag, KEV
    // delisting and the alert memory), 0025_compliance_versions (0.15, a version and an SBOM on a
    // compliance report), 0026_chat_exploited_event (0.15, the exploited-vulnerability event on the
    // chat webhooks that have the weekly digest), 0027_vulnerability_decisions_repair (0.16, the
    // decisions of main Trivy issues closed with false positive or won't fix),
    // 0028_vulnerability_vendor_ids (0.16, Trivy's vendor ids on a match; every package matched
    // again, approved 2026-11-14), 0029_vulnerability_alert_projects (0.16, the day one of each
    // project's vulnerability alerts, approved 2026-11-15), 0030_vulnerability_alert_items_checked
    // (0.16, the re-check an alert target's pairs were last read at, approved 2026-11-15),
    // 0031_sbom_versions (0.16, SBOM versions, source packages and the package search, approved
    // 2026-11-16), 0032_jira (0.16, Jira connections, mappings and links, approved 2026-11-17),
    // 0033_fix_mrs (0.16, fix merge requests, approved 2026-11-18), 0034_azure_devops (Azure
    // DevOps connections, approved 2026-11-21 with the Azure DevOps design), 0035_scm_connection_problem (the
    // background problem of an SCM connection, approved 2026-11-23), 0036_azure_ci_setup (the Azure
    // DevOps CI setup columns of the onboarding items and runs, approved 2026-11-24),
    // 0037_azure_boards (the Azure Boards mappings and links of the Azure DevOps design §8, sub-plan 8
    // Ruling 1, 2026-11-25), 0038_branch_cleanup (issue #38, the cleanup of inactive branches and
    // merge requests on projects, approved 2026-11-25), 0039_task_checks (0.19, the task checks of merge
    // requests and the task-check feature of llm_requests), 0040_organization_tokens (0.20,
    // organization access tokens on api_tokens and the token actor of audit_events),
    // 0041_identity_sso_username (sso_username column, index, and length check on identities),
    // 0042_analysis_not_scanned (0.21, the committed files a scan left out, on analyses),
    // 0043_malicious_packages (0.22, the malware list and the publication dates of packages,
    // approved 2026-12-28),
    // 0044_forgejo (the forgejo provider in the provider checks of scm_connections and review_replies).
    expect(await pendingMigrations(t.db, MIGRATIONS_DIR)).toBe(45);
    expect(await readinessCheck(t.db, MIGRATIONS_DIR)()).toBe(false);
    await runMigrations(t.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(t.db, MIGRATIONS_DIR)).toBe(0);
    expect(await readinessCheck(t.db, MIGRATIONS_DIR)()).toBe(true);
  });

  it('is safe when several replicas migrate at once', async () => {
    t = await createTestDatabase({ migrated: false });
    const pool = t.pool;
    await Promise.all([1, 2, 3].map(() => runMigrations(pool, MIGRATIONS_DIR)));
    expect(await pendingMigrations(t.db, MIGRATIONS_DIR)).toBe(0);
  });

  it('adds the GitHub App columns to a database that holds plan 2A rows (0003, github.md §2.5)', async () => {
    t = await createTestDatabase({ migrated: false });
    const upTo2A = migrationsUpTo(3); // 0000_extensions, 0001_init, 0002_analyses_scm_context
    try {
      await runMigrations(t.pool, upTo2A.dir);
    } finally {
      upTo2A.remove();
    }
    // 0003 and every later migration: independent of how many come after.
    expect(await pendingMigrations(t.db, MIGRATIONS_DIR)).toBe(journalLength() - 3);
    const org = randomUUID();
    const connection = randomUUID();
    const envelope = { v: 1, iv: 'aXY=', ct: 'Y3Q=', tag: 'dGFn' };
    await t.pool.query(`INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-2a', 'Mig')`, [
      org,
    ]);
    await t.pool.query(
      `INSERT INTO scm_connections (id, organization_id, provider, base_url, token_enc)
       VALUES ($1, $2, 'gitlab', 'https://gitlab.example.com', $3)`,
      [connection, org, JSON.stringify(envelope)],
    );
    await runMigrations(t.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(t.db, MIGRATIONS_DIR)).toBe(0);
    const { rows } = await t.pool.query(
      'SELECT provider, base_url, token_enc, app_id, webhook_secret_enc FROM scm_connections WHERE id = $1',
      [connection],
    );
    expect(rows).toEqual([
      {
        provider: 'gitlab',
        base_url: 'https://gitlab.example.com',
        token_enc: envelope,
        app_id: null,
        webhook_secret_enc: null,
      },
    ]);
  });

  it('adds llm_requests to a database that holds plan 2C rows (0004, llm.md §11.1, DM-1)', async () => {
    t = await createTestDatabase({ migrated: false });
    const upTo2C = migrationsUpTo(4); // 0000–0003
    try {
      await runMigrations(t.pool, upTo2C.dir);
    } finally {
      upTo2C.remove();
    }
    // 0004 and every later migration.
    expect(await pendingMigrations(t.db, MIGRATIONS_DIR)).toBe(journalLength() - 4);
    const org = randomUUID();
    const project = randomUUID();
    const user = randomUUID();
    const connection = randomUUID();
    const envelope = { v: 1, iv: 'aXY=', ct: 'Y3Q=', tag: 'dGFn' };
    await t.pool.query(`INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-2c', 'Mig')`, [
      org,
    ]);
    await t.pool.query(
      `INSERT INTO scm_connections (id, organization_id, provider, base_url, token_enc, app_id)
       VALUES ($1, $2, 'github', 'https://api.github.com', $3, '12345')`,
      [connection, org, JSON.stringify(envelope)],
    );
    await t.pool.query(
      `INSERT INTO projects (id, organization_id, key, name, scm_connection_id)
       VALUES ($1, $2, 'mig/2c', 'P', $3)`,
      [project, org, connection],
    );
    await t.pool.query(`INSERT INTO users (id, username) VALUES ($1, 'mig-2c-user')`, [user]);
    await runMigrations(t.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(t.db, MIGRATIONS_DIR)).toBe(0);
    // The existing rows are untouched, and the new table is empty and usable.
    const { rows: before } = await t.pool.query(
      `SELECT p.key, c.app_id, c.token_enc FROM projects p
         JOIN scm_connections c ON c.id = p.scm_connection_id WHERE p.id = $1`,
      [project],
    );
    expect(before).toEqual([{ key: 'mig/2c', app_id: '12345', token_enc: envelope }]);
    const { rows: empty } = await t.pool.query('SELECT count(*)::int AS n FROM llm_requests');
    expect(empty).toEqual([{ n: 0 }]);
    await t.pool.query(
      `INSERT INTO llm_requests (id, organization_id, project_id, user_id, feature, cache_key,
         provider, provider_host, model, prompt_version, input_sha256, input_bytes, fields)
       VALUES ($1, $2, $3, $4, 'explain', $5, 'openai', 'api.example.com', 'm', 'explain.v1',
               $6, 10, '{rule,message}')`,
      [randomUUID(), org, project, user, 'a'.repeat(64), 'b'.repeat(64)],
    );
    const { rows } = await t.pool.query(
      'SELECT status, attempts, redactions, issue_id, result, prompt, post FROM llm_requests',
    );
    expect(rows).toEqual([
      {
        status: 'queued',
        attempts: 0,
        redactions: 0,
        issue_id: null,
        result: null,
        prompt: null,
        post: null,
      },
    ]);
    // Tenancy: deleting the organisation leaves no orphan.
    await t.pool.query('DELETE FROM organizations WHERE id = $1', [org]);
    const { rows: gone } = await t.pool.query('SELECT count(*)::int AS n FROM llm_requests');
    expect(gone).toEqual([{ n: 0 }]);
  });

  it('adds project grants and audit events to a database already at 0004 (0005, rbac-audit.md §7)', async () => {
    t = await createTestDatabase({ migrated: false });
    const upTo4 = migrationsUpTo(5); // 0000_extensions … 0004_llm_requests
    try {
      await runMigrations(t.pool, upTo4.dir);
    } finally {
      upTo4.remove();
    }
    expect(await pendingMigrations(t.db, MIGRATIONS_DIR)).toBe(journalLength() - 5);
    const org = randomUUID();
    const project = randomUUID();
    const user = randomUUID();
    await t.pool.query(`INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-4c', 'Mig')`, [
      org,
    ]);
    await t.pool.query(`INSERT INTO users (id, username) VALUES ($1, 'mig-4c-user')`, [user]);
    await t.pool.query(
      `INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, 'admin')`,
      [org, user],
    );
    await t.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/4c', 'P')`,
      [project, org],
    );
    await runMigrations(t.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(t.db, MIGRATIONS_DIR)).toBe(0);
    // The existing membership row (a pre-4C community role) is untouched by the widened CHECK.
    const { rows: membershipRows } = await t.pool.query(
      'SELECT organization_id, user_id, role FROM memberships WHERE organization_id = $1',
      [org],
    );
    expect(membershipRows).toEqual([{ organization_id: org, user_id: user, role: 'admin' }]);
    // The new project_memberships table is empty and usable.
    const { rows: empty } = await t.pool.query(
      'SELECT count(*)::int AS n FROM project_memberships',
    );
    expect(empty).toEqual([{ n: 0 }]);
    await t.pool.query(
      `INSERT INTO project_memberships (project_id, user_id, role) VALUES ($1, $2, 'viewer')`,
      [project, user],
    );
    const { rows: grant } = await t.pool.query(
      'SELECT project_id, user_id, role FROM project_memberships WHERE project_id = $1',
      [project],
    );
    expect(grant).toEqual([{ project_id: project, user_id: user, role: 'viewer' }]);
    // A project grant is removed with the project (cascade), never orphaned.
    await t.pool.query('DELETE FROM projects WHERE id = $1', [project]);
    const { rows: gone } = await t.pool.query(
      'SELECT count(*)::int AS n FROM project_memberships WHERE project_id = $1',
      [project],
    );
    expect(gone).toEqual([{ n: 0 }]);
    // audit_events is empty and its immutability trigger already guards it.
    const { rows: auditEmpty } = await t.pool.query('SELECT count(*)::int AS n FROM audit_events');
    expect(auditEmpty).toEqual([{ n: 0 }]);
  });

  it('adds the SSO and SCIM tables to a database already at 0005 without changing a row (0006, sso-scim.md §13)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo5 = migrationsUpTo(6); // 0000_extensions … 0005_rbac_audit
    try {
      await runMigrations(db.pool, upTo5.dir);
    } finally {
      upTo5.remove();
    }
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 6);
    const org = randomUUID();
    const project = randomUUID();
    const admin = randomUUID();
    const viewer = randomUUID();
    await db.pool.query(`INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-4d', 'Mig')`, [
      org,
    ]);
    await db.pool.query(
      `INSERT INTO users (id, username, email, password_hash, is_instance_admin)
       VALUES ($1, 'mig-4d-admin', 'a@example.com', 'x', true), ($2, 'mig-4d-viewer', NULL, NULL, false)`,
      [admin, viewer],
    );
    await db.pool.query(
      `INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, 'admin'), ($1, $3, 'viewer')`,
      [org, admin, viewer],
    );
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/4d', 'P')`,
      [project, org],
    );
    await db.pool.query(
      `INSERT INTO project_memberships (project_id, user_id, role) VALUES ($1, $2, 'project_admin')`,
      [project, viewer],
    );
    await db.pool.query(
      `INSERT INTO sessions (id, user_id, expires_at) VALUES ('\\x0102', $1, now() + interval '1 day')`,
      [admin],
    );
    await db.pool.query(
      `INSERT INTO api_tokens (id, kind, user_id, name, prefix, secret_hash, scopes)
       VALUES ($1, 'personal', $2, 't', 'qlr_abcdefgh', '\\x00', '{read}')`,
      [randomUUID(), admin],
    );

    // Every row of every table, as JSON, before and after (the new columns aside: 0006's
    // managed_by_connection_id, 0038's cleanup columns of projects, 0040's organization_id of
    // api_tokens, checked below).
    const snapshot = async (): Promise<Record<string, string[]>> => {
      const { rows: tables } = await db.pool.query<{ name: string }>(
        `SELECT table_name AS name FROM information_schema.tables
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1`,
      );
      const out: Record<string, string[]> = {};
      for (const { name } of tables) {
        const { rows } = await db.pool.query<{ r: string }>(
          `SELECT (to_jsonb(x) - 'managed_by_connection_id' - 'cleanup_branches_days'
                   - 'cleanup_merge_requests_days' - 'cleanup_keep_branches'
                   - 'organization_id')::text AS r
             FROM "${name}" x ORDER BY 1`,
        );
        out[name] = rows.map((row) => row.r);
      }
      return out;
    };
    const before = await snapshot();
    expect(before.memberships).toHaveLength(2);
    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    const after = await snapshot();

    // 0006 adds the SSO and SCIM tables; the run to the latest migration adds the later tables too.
    const added0006 = [
      'identities',
      'scim_group_members',
      'scim_groups',
      'scim_tokens',
      'sso_connections',
      'sso_group_mappings',
      'sso_states',
    ];
    const added = [
      ...added0006,
      'compliance_reports', // 0007_compliance_reports
      'boards_links', // 0037_azure_boards
      'project_boards_settings', // 0037_azure_boards
      'jira_connections', // 0032_jira
      'jira_links', // 0032_jira
      'dependency_fixes', // 0033_fix_mrs
      'project_fix_settings', // 0033_fix_mrs
      'project_jira_settings', // 0032_jira
      'matched_packages', // 0021_vulndb
      'malicious_packages', // 0043_malicious_packages
      'package_publications', // 0043_malicious_packages
      'target_vulnerabilities', // 0021_vulndb
      'vulnerability_decisions', // 0022_vulnerability_decisions
      'vulnerability_alert_items', // 0024_vulnerability_alerts
      'vulnerability_alert_projects', // 0029_vulnerability_alert_projects
      'vulnerability_alert_targets', // 0024_vulnerability_alerts
      'vulnerability_epss', // 0023_vulnerability_priority
      'vulnerability_kev', // 0023_vulnerability_priority
      'vulnerability_target_checks', // 0022_vulnerability_decisions
      'vulndb_chunks', // 0021_vulndb
      'vulndb_datasets', // 0021_vulndb
      'vulnerability_matches', // 0021_vulndb
      'branch_dependencies', // 0008_branch_dependencies
      'mail_messages', // 0009_mail
      'account_tokens', // 0010_account_tokens
      'notification_preferences', // 0011_notifications
      'oauth_clients', // 0013_oauth
      'oauth_grants', // 0013_oauth
      'oauth_requests', // 0013_oauth
      'oauth_tokens', // 0013_oauth
      'project_versions', // 0020_versions
      'project_vulnerability_settings', // 0020_versions
      'project_watches',
      'repository_setup_items', // 0019_onboarding
      'repository_setup_runs', // 0019_onboarding
      'review_findings', // 0016_review_runs
      'review_replies', // 0017_review_replies
      'review_runs', // 0016_review_runs
      'review_snapshot_files', // 0015_review_snapshots
      'review_snapshots', // 0015_review_snapshots
      'setup_checklist_closures', // 0019_onboarding
      'task_checks', // 0039_task_checks
      'version_dependencies', // 0020_versions
    ].sort();
    expect(Object.keys(after).filter((name) => !(name in before))).toEqual(added);
    for (const name of added) expect(after[name], name).toEqual([]);
    for (const name of Object.keys(before)) expect(after[name], name).toEqual(before[name]);
    // The existing memberships and project grants are all manual.
    const { rows: managed } = await db.pool.query(
      `SELECT (SELECT count(*)::int FROM memberships WHERE managed_by_connection_id IS NULL) AS m,
              (SELECT count(*)::int FROM project_memberships WHERE managed_by_connection_id IS NULL) AS p`,
    );
    expect(managed).toEqual([{ m: 2, p: 1 }]);
    // 0038 (issue #38): an existing project follows the server default, which is off, and keeps
    // no pattern: an upgrade deletes nothing more than before.
    const { rows: cleanup } = await db.pool.query(
      `SELECT cleanup_branches_days AS b, cleanup_merge_requests_days AS m,
              cleanup_keep_branches AS k FROM projects`,
    );
    expect(cleanup).toEqual([{ b: null, m: null, k: [] }]);
  });

  it('adds the review tables to a database that holds AI requests and keeps every request (0016, phase 6I-3)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo15 = migrationsUpTo(16); // 0000_extensions … 0015_review_snapshots
    try {
      await runMigrations(db.pool, upTo15.dir);
    } finally {
      upTo15.remove();
    }
    // 0016 and every later migration.
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 16);
    const org = randomUUID();
    const project = randomUUID();
    await db.pool.query(`INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-6i3', 'Mig')`, [
      org,
    ]);
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/6i3', 'P')`,
      [project, org],
    );
    for (const feature of ['explain', 'triage', 'fix']) {
      await insertLlmRequest(db, org, project, feature);
    }
    const requests = async () =>
      (
        await db.pool.query(
          'SELECT id, feature, status, prompt_version, cache_key FROM llm_requests ORDER BY feature',
        )
      ).rows;
    const before = await requests();
    expect(before).toHaveLength(3);

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    // Dropping and adding the feature check changed no request, and the new tables are empty.
    expect(await requests()).toEqual(before);
    for (const table of ['review_runs', 'review_findings']) {
      const { rows } = await db.pool.query(`SELECT count(*)::int AS n FROM ${table}`);
      expect(rows, table).toEqual([{ n: 0 }]);
    }
    // The widened check lists review, and still refuses any other value.
    await insertLlmRequest(db, org, project, 'review');
    await expect(insertLlmRequest(db, org, project, 'poem')).rejects.toMatchObject({
      code: '23514',
      constraint: 'llm_requests_feature_check',
    });
  });

  it('marks the versions that hold packages as having an inventory (0021, vulnerability database)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo20 = migrationsUpTo(21); // 0000_extensions … 0020_versions
    try {
      await runMigrations(db.pool, upTo20.dir);
    } finally {
      upTo20.remove();
    }
    const org = randomUUID();
    const project = randomUUID();
    const withPackages = randomUUID();
    const without = randomUUID();
    await db.pool.query(
      `INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-0021', 'Mig')`,
      [org],
    );
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/0021', 'P')`,
      [project, org],
    );
    for (const [id, label] of [
      [withPackages, '1.0.0'],
      [without, '2.0.0'],
    ] as const) {
      await db.pool.query(
        `INSERT INTO project_versions (id, project_id, label, source, analyzed_at)
         VALUES ($1, $2, $3, 'tag', now())`,
        [id, project, label],
      );
    }
    await db.pool.query(
      `INSERT INTO version_dependencies (version_id, path, ecosystem, name, version, licenses)
       VALUES ($1, 'package.json', 'npm', 'zod', '4.0.0', '{MIT}')`,
      [withPackages],
    );

    await runMigrations(db.pool, MIGRATIONS_DIR);
    const { rows } = await db.pool.query(
      'SELECT label, has_inventory FROM project_versions ORDER BY label',
    );
    expect(rows).toEqual([
      { label: '1.0.0', has_inventory: true },
      { label: '2.0.0', has_inventory: false },
    ]);
  });

  it('names the package of Trivy issues and turns main decisions into project-wide ones (0022, vulnerability decisions)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo21 = migrationsUpTo(22); // 0000_extensions … 0021_vulndb
    try {
      await runMigrations(db.pool, upTo21.dir);
    } finally {
      upTo21.remove();
    }
    const org = randomUUID();
    const project = randomUUID();
    const main = randomUUID();
    const release = randomUUID();
    const trivyRule = randomUUID();
    const otherRule = randomUUID();
    const user = randomUUID();
    const message = 'lodash 4.17.20: CVE-2026-0001 Prototype pollution (fixed in 4.17.21)';
    await db.pool.query(
      `INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-0022', 'Mig')`,
      [org],
    );
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/0022', 'P')`,
      [project, org],
    );
    await db.pool.query(
      `INSERT INTO users (id, username, email) VALUES ($1, 'mig0022', 'u@mig.test')`,
      [user],
    );
    await db.pool.query(
      `INSERT INTO branches (id, project_id, kind, name, is_main) VALUES ($1, $3, 'branch', 'main', true), ($2, $3, 'branch', 'release/1.x', false)`,
      [main, release, project],
    );
    for (const [id, engine, ruleId] of [
      [trivyRule, 'trivy', 'CVE-2026-0001'],
      [otherRule, 'qualor', 'Q-1'],
    ] as const) {
      await db.pool.query(
        `INSERT INTO rules (id, key, engine_id, engine_rule_id, name, default_severity, quality, kind, origin)
         VALUES ($1, $2, $3, $4, $4, 'high', 'security', 'issue', 'reported')`,
        [id, `${engine}:${ruleId}`, engine, ruleId],
      );
    }
    const user2 = randomUUID();
    await db.pool.query(
      `INSERT INTO users (id, username, email) VALUES ($1, 'mig0022b', 'b@mig.test')`,
      [user2],
    );
    const issue = async (
      branch: string,
      rule: string,
      text: string,
      status: string,
      options: { id?: string; resolvedAt?: string | null; by?: string } = {},
    ) => {
      const id = options.id ?? randomUUID();
      await db.pool.query(
        `INSERT INTO issues (id, project_id, branch_id, rule_id, fingerprint, line_hash, context_hash,
           message, severity, quality, kind, status, first_seen_at, resolved_at, resolved_by)
         VALUES ($1, $2, $3, $4, $5, 'h', 'c', $6, 'high', 'security', 'issue', $7, now(), $8, $9)`,
        [
          id,
          project,
          branch,
          rule,
          id.replaceAll('-', ''),
          text,
          status,
          options.resolvedAt === undefined ? new Date() : options.resolvedAt,
          options.by ?? user,
        ],
      );
      return id;
    };
    const onMain = await issue(main, trivyRule, message, 'false_positive');
    const onRelease = await issue(release, trivyRule, message, 'false_positive');
    const other = await issue(main, otherRule, 'Something: Q-1 else', 'false_positive');
    const statusChange = (id: string, to: string, comment: string) =>
      db.pool.query(
        `INSERT INTO issue_changes (id, issue_id, field, old_value, new_value, comment, created_at)
         VALUES ($1, $2, 'status', 'open', $3, $4, now())`,
        [randomUUID(), id, to, comment],
      );
    await db.pool.query(
      `INSERT INTO issue_changes (id, issue_id, field, old_value, new_value, comment, created_at)
       VALUES ($1, $2, 'status', 'open', 'false_positive', 'Not reachable', now()),
              ($3, $2, 'comment', NULL, NULL, 'Later remark', now() + interval '1 second')`,
      [randomUUID(), onMain, randomUUID()],
    );
    // Tie-break cases (D8): each pair is a package, named by the first token of the message.
    const pairMessage = (pkg: string) => `${pkg} 1.0.0: CVE-2026-0001 Something`;
    const early = '2026-01-01T10:00:00Z';
    const late = '2026-02-01T10:00:00Z';
    // The later resolved_at wins, with its status, decider and latest status-change comment.
    const loser1 = await issue(main, trivyRule, pairMessage('minimist'), 'false_positive', {
      resolvedAt: early,
    });
    const winner1 = await issue(main, trivyRule, pairMessage('minimist'), 'false_positive', {
      resolvedAt: late,
      by: user2,
    });
    await statusChange(loser1, 'false_positive', 'old');
    await statusChange(winner1, 'false_positive', 'new');
    // A set resolved_at beats NULL.
    const nulled = await issue(main, trivyRule, pairMessage('semver'), 'false_positive', {
      resolvedAt: null,
    });
    const set = await issue(main, trivyRule, pairMessage('semver'), 'false_positive', {
      resolvedAt: early,
      by: user2,
    });
    await statusChange(nulled, 'false_positive', 'null one');
    await statusChange(set, 'false_positive', 'set one');
    // A wont_fix winner.
    const fp = await issue(main, trivyRule, pairMessage('tar'), 'false_positive', {
      resolvedAt: early,
    });
    const wf = await issue(main, trivyRule, pairMessage('tar'), 'wont_fix', {
      resolvedAt: late,
      by: user2,
    });
    await statusChange(fp, 'false_positive', 'fp');
    await statusChange(wf, 'wont_fix', 'wf');
    // Equal resolved_at: the higher id wins.
    const low = await issue(main, trivyRule, pairMessage('qs'), 'false_positive', {
      id: '00000000-0000-4000-8000-000000000001',
      resolvedAt: early,
    });
    const high = await issue(main, trivyRule, pairMessage('qs'), 'wont_fix', {
      id: '00000000-0000-4000-8000-000000000002',
      resolvedAt: early,
      by: user2,
    });
    await statusChange(low, 'false_positive', 'low');
    await statusChange(high, 'wont_fix', 'high');
    // A winner without any status change has no comment.
    const old = await issue(main, trivyRule, pairMessage('yaml'), 'false_positive', {
      resolvedAt: early,
    });
    await issue(main, trivyRule, pairMessage('yaml'), 'wont_fix', { resolvedAt: late, by: user2 });
    await statusChange(old, 'false_positive', 'kept out');

    await runMigrations(db.pool, MIGRATIONS_DIR);
    const { rows: names } = await db.pool.query(
      'SELECT id, package_name FROM issues WHERE id = ANY($1)',
      [[onMain, onRelease, other]],
    );
    expect(Object.fromEntries(names.map((r) => [r.id, r.package_name]))).toEqual({
      [onMain]: 'lodash',
      [onRelease]: 'lodash',
      [other]: null,
    });
    const { rows } = await db.pool.query(
      `SELECT project_id, package_name, vulnerability_id, branch_id, version_id, status, reason,
              comment, decided_by FROM vulnerability_decisions ORDER BY package_name`,
    );
    const decision = (pkg: string, status: string, comment: string | null, by: string) => ({
      project_id: project,
      package_name: pkg,
      vulnerability_id: 'CVE-2026-0001',
      branch_id: null,
      version_id: null,
      status,
      reason: null,
      comment,
      decided_by: by,
    });
    expect(rows).toEqual([
      decision('lodash', 'false_positive', 'Not reachable', user),
      decision('minimist', 'false_positive', 'new', user2),
      decision('qs', 'wont_fix', 'high', user2),
      decision('semver', 'false_positive', 'set one', user2),
      decision('tar', 'wont_fix', 'wf', user2),
      decision('yaml', 'wont_fix', null, user2),
    ]);
    const { rows: indexes } = await db.pool.query(
      `SELECT indexname FROM pg_indexes WHERE tablename = 'issues' AND indexname = 'issues_package_idx'`,
    );
    expect(indexes).toHaveLength(1);
  });

  it('builds the package index of issues after the backfill fills the column (0022, final review F6)', () => {
    const statements = readFileSync(
      path.join(MIGRATIONS_DIR, '0022_vulnerability_decisions.sql'),
      'utf8',
    )
      .split('--> statement-breakpoint')
      .map((statement) => statement.trim());
    const backfill = statements.findIndex((s) =>
      s.startsWith('UPDATE "issues" SET "package_name"'),
    );
    const index = statements.findIndex((s) => s.startsWith('CREATE INDEX "issues_package_idx"'));
    expect(backfill).toBeGreaterThan(-1);
    expect(index).toBeGreaterThan(backfill);
  });

  it('adds the replies ledger to a database that holds connections, runs and AI requests, and keeps every row (0017, phase 6I-4)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo16 = migrationsUpTo(17); // 0000_extensions … 0016_review_runs
    try {
      await runMigrations(db.pool, upTo16.dir);
    } finally {
      upTo16.remove();
    }
    // 0017 and every later migration.
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 17);
    const org = randomUUID();
    const project = randomUUID();
    const branch = randomUUID();
    const analysis = randomUUID();
    const envelope = JSON.stringify({ v: 1, iv: 'aXY=', ct: 'Y3Q=', tag: 'dGFn' });
    await db.pool.query(`INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-6i4', 'Mig')`, [
      org,
    ]);
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/6i4', 'P')`,
      [project, org],
    );
    await db.pool.query(
      `INSERT INTO branches (id, project_id, kind, name) VALUES ($1, $2, 'merge_request', '7')`,
      [branch, project],
    );
    await db.pool.query(`INSERT INTO analyses (id, project_id) VALUES ($1, $2)`, [
      analysis,
      project,
    ]);
    await db.pool.query(
      `INSERT INTO review_runs (id, project_id, branch_id, analysis_id, deadline_at)
       VALUES ($1, $2, $3, $4, now())`,
      [randomUUID(), project, branch, analysis],
    );
    await db.pool.query(
      `INSERT INTO scm_connections (id, organization_id, provider, base_url, token_enc, app_id, webhook_secret_enc)
       VALUES ($1, $2, 'gitlab', 'https://gitlab.example.com', $3, NULL, NULL),
              ($4, $2, 'github', 'https://api.github.com', $3, '12345', $3)`,
      [randomUUID(), org, envelope, randomUUID()],
    );
    await insertLlmRequest(db, org, project, 'review');
    const rowsOf = async (table: string) =>
      (
        await db.pool.query<{ row: Record<string, unknown> }>(
          `SELECT to_jsonb(x) AS row FROM ${table} x ORDER BY x.id`,
        )
      ).rows.map((r) => r.row);
    const before = {
      connections: await rowsOf('scm_connections'),
      runs: await rowsOf('review_runs'),
      requests: await rowsOf('llm_requests'),
    };
    expect(before.connections).toHaveLength(2);
    expect(before.runs).toHaveLength(1);
    expect(before.requests).toHaveLength(1);

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    // Dropping and adding two checks changed no row, and the connections only gained their two flags (0019, 0033) and
    // three NULL Azure columns (0034) and a NULL problem (0035).
    expect(await rowsOf('scm_connections')).toEqual(
      before.connections.map((c) => ({
        ...c,
        ci_setup_allowed: false,
        fix_mrs_allowed: false,
        azure_auth: null,
        azure_tenant_id: null,
        azure_client_id: null,
        problem: null,
      })),
    );
    expect(await rowsOf('llm_requests')).toEqual(before.requests);
    expect(await rowsOf('review_runs')).toEqual(
      before.runs.map((run) => ({ ...run, requested_by: null })),
    );
    const { rows: ledger } = await db.pool.query('SELECT count(*)::int AS n FROM review_replies');
    expect(ledger).toEqual([{ n: 0 }]);

    // The relaxed check lets a GitLab connection hold a webhook secret and still refuses an App id
    // on it, and a GitHub connection without one.
    const insertConnection = (provider: string, appId: string | null, secret: string | null) =>
      db.pool.query(
        `INSERT INTO scm_connections (id, organization_id, provider, base_url, token_enc, app_id, webhook_secret_enc)
         VALUES ($1, $2, $3, 'https://x.example', $4, $5, $6)`,
        [randomUUID(), org, provider, envelope, appId, secret],
      );
    await insertConnection('gitlab', null, envelope);
    for (const [provider, appId] of [
      ['gitlab', '1'],
      ['github', null],
    ] as const) {
      await expect(insertConnection(provider, appId, envelope)).rejects.toMatchObject({
        code: '23514',
        constraint: 'scm_connections_github_app_check',
      });
    }
    // The widened check lists review-reply, and still refuses any other value.
    await insertLlmRequest(db, org, project, 'review-reply');
    await expect(insertLlmRequest(db, org, project, 'poem')).rejects.toMatchObject({
      code: '23514',
      constraint: 'llm_requests_feature_check',
    });
  });

  it('0039 lets llm_requests record task-check and still refuses an unknown feature', async () => {
    const db = await createTestDatabase();
    t = db;
    const org = randomUUID();
    const project = randomUUID();
    await db.pool.query(`INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-tc', 'Mig')`, [
      org,
    ]);
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/tc', 'P')`,
      [project, org],
    );
    for (const feature of ['explain', 'triage', 'fix', 'review', 'review-reply', 'task-check']) {
      await insertLlmRequest(db, org, project, feature);
    }
    await expect(insertLlmRequest(db, org, project, 'poem')).rejects.toMatchObject({
      code: '23514',
      constraint: 'llm_requests_feature_check',
    });
  });

  it('gives every existing rule the scope all and every profile row no override (0018, 0.13)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo17 = migrationsUpTo(18); // 0000_extensions … 0017_review_replies
    try {
      await runMigrations(db.pool, upTo17.dir);
    } finally {
      upTo17.remove();
    }
    // 0018 and every later migration.
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 18);
    const org = randomUUID();
    const profile = randomUUID();
    const rule = randomUUID();
    await db.pool.query(`INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-013', 'Mig')`, [
      org,
    ]);
    await db.pool.query(
      `INSERT INTO rules (id, key, engine_id, engine_rule_id, name, default_severity, quality, kind, origin)
       VALUES ($1, 'sonarjs:S2004', 'sonarjs', 'S2004', 'S2004', 'medium', 'maintainability', 'issue', 'reported')`,
      [rule],
    );
    await db.pool.query(
      `INSERT INTO quality_profiles (id, organization_id, name, language) VALUES ($1, $2, 'P', 'typescript')`,
      [profile, org],
    );
    await db.pool.query(
      `INSERT INTO profile_rules (profile_id, rule_id, active, severity_override) VALUES ($1, $2, false, 'high')`,
      [profile, rule],
    );

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    const { rows: scoped } = await db.pool.query(
      `SELECT r.scope, pr.active, pr.severity_override, pr.scope_override
         FROM profile_rules pr JOIN rules r ON r.id = pr.rule_id`,
    );
    expect(scoped).toEqual([
      { scope: 'all', active: false, severity_override: 'high', scope_override: null },
    ]);
    // The checks take the three scopes and nothing else.
    await db.pool.query(`UPDATE rules SET scope = 'main' WHERE id = $1`, [rule]);
    await db.pool.query(`UPDATE profile_rules SET scope_override = 'test'`);
    await expect(
      db.pool.query(`UPDATE rules SET scope = 'Main' WHERE id = $1`, [rule]),
    ).rejects.toMatchObject({ code: '23514', constraint: 'rules_scope_check' });
    await expect(
      db.pool.query(`UPDATE profile_rules SET scope_override = 'tests'`),
    ).rejects.toMatchObject({ code: '23514', constraint: 'profile_rules_scope_check' });
  });

  it('turns the vulnerability alerts on for every existing watch (0024, 0.15)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo23 = migrationsUpTo(24); // 0000_extensions … 0023_vulnerability_priority
    try {
      await runMigrations(db.pool, upTo23.dir);
    } finally {
      upTo23.remove();
    }
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 24);
    const org = randomUUID();
    const project = randomUUID();
    const user = randomUUID();
    await db.pool.query(`INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-4b', 'Mig')`, [
      org,
    ]);
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/4b', 'P')`,
      [project, org],
    );
    await db.pool.query(`INSERT INTO users (id, username) VALUES ($1, 'mig-4b-user')`, [user]);
    await db.pool.query(`INSERT INTO project_watches (user_id, project_id) VALUES ($1, $2)`, [
      user,
      project,
    ]);
    await db.pool.query(
      `INSERT INTO vulnerability_kev (vulnerability_id, date_added) VALUES ('CVE-2024-1000', '2026-01-01')`,
    );

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    const { rows } = await db.pool.query(
      `SELECT w.new_vulnerabilities, (SELECT delisted_at FROM vulnerability_kev) AS delisted
         FROM project_watches w`,
    );
    expect(rows).toEqual([{ new_vulnerabilities: true, delisted: null }]);
  });

  it('adds the exploited-vulnerability event to the chat webhooks that have the digest (0026)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo25 = migrationsUpTo(26); // 0000_extensions … 0025_compliance_versions
    try {
      await runMigrations(db.pool, upTo25.dir);
    } finally {
      upTo25.remove();
    }
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 26);
    const org = randomUUID();
    await db.pool.query(
      `INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-0026', 'Mig')`,
      [org],
    );
    const hook = async (kind: string, events: string[]) => {
      const id = randomUUID();
      const chat = kind !== 'generic';
      await db.pool.query(
        `INSERT INTO webhook_subscriptions (id, organization_id, kind, url, url_enc, secret_enc, events)
         VALUES ($1, $2, $3, 'https://example.com/hook', $4, $5, $6)`,
        [id, org, kind, chat ? '{}' : null, chat ? null : '{}', events],
      );
      return id;
    };
    const withDigest = await hook('slack', ['gate.failed', 'digest.weekly']);
    const teams = await hook('teams', ['digest.weekly']);
    const noDigest = await hook('slack', ['gate.failed']);
    const has = await hook('slack', ['digest.weekly', 'vulnerabilities.exploited']);
    const generic = await hook('generic', ['digest.weekly', 'analysis.completed']);
    const events = async () =>
      Object.fromEntries(
        (await db.pool.query('SELECT id, events FROM webhook_subscriptions')).rows.map(
          (r: { id: string; events: string[] }) => [r.id, r.events],
        ),
      );

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    const after = await events();
    expect(after).toEqual({
      [withDigest]: ['gate.failed', 'digest.weekly', 'vulnerabilities.exploited'],
      [teams]: ['digest.weekly', 'vulnerabilities.exploited'],
      [noDigest]: ['gate.failed'],
      [has]: ['digest.weekly', 'vulnerabilities.exploited'],
      [generic]: ['digest.weekly', 'analysis.completed'],
    });

    // Running the statement again changes nothing.
    const statement = readFileSync(
      path.join(MIGRATIONS_DIR, '0026_chat_exploited_event.sql'),
      'utf8',
    )
      .split('--> statement-breakpoint')
      .join(' ');
    await db.pool.query(statement);
    expect(await events()).toEqual(after);
  });

  it('writes the project decisions main Trivy issues kept through a close (0027)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo26 = migrationsUpTo(27); // 0000_extensions … 0026_chat_exploited_event
    try {
      await runMigrations(db.pool, upTo26.dir);
    } finally {
      upTo26.remove();
    }
    const org = randomUUID();
    const project = randomUUID();
    const main = randomUUID();
    const release = randomUUID();
    const user = randomUUID();
    const decider = randomUUID();
    await db.pool.query(
      `INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-0027', 'Mig')`,
      [org],
    );
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/0027', 'P')`,
      [project, org],
    );
    await db.pool.query(
      `INSERT INTO users (id, username, email) VALUES ($1, 'mig0027', 'u@mig.test'), ($2, 'mig0027b', 'b@mig.test')`,
      [user, decider],
    );
    await db.pool.query(
      `INSERT INTO branches (id, project_id, kind, name, is_main) VALUES ($1, $3, 'branch', 'main', true), ($2, $3, 'branch', 'release/1.x', false)`,
      [main, release, project],
    );
    const rules = new Map<string, string>();
    const rule = async (cve: string) => {
      const id = randomUUID();
      rules.set(cve, id);
      await db.pool.query(
        `INSERT INTO rules (id, key, engine_id, engine_rule_id, name, default_severity, quality, kind, origin)
         VALUES ($1, $2, 'trivy', $3, $3, 'high', 'security', 'issue', 'reported')`,
        [id, `trivy:${cve}`, cve],
      );
      return id;
    };
    const issue = async (
      branch: string,
      cve: string,
      pkg: string | null,
      status: string,
      resolvedAt: string | null,
    ) => {
      const id = randomUUID();
      const ruleId = rules.get(cve) ?? (await rule(cve));
      await db.pool.query(
        `INSERT INTO issues (id, project_id, branch_id, rule_id, fingerprint, line_hash, context_hash,
           message, severity, quality, kind, status, first_seen_at, resolved_at, resolved_by, package_name)
         VALUES ($1, $2, $3, $4, $5, 'h', 'c', $6, 'high', 'security', 'issue', $7, now(), $8, $9, $10)`,
        [
          id,
          project,
          branch,
          ruleId,
          id.replaceAll('-', ''),
          `${pkg ?? 'unnamed'} 1.0: ${cve} x`,
          status,
          resolvedAt,
          user,
          pkg,
        ],
      );
      return id;
    };
    const change = (
      issueId: string,
      from: string,
      to: string,
      comment: string | null,
      at: string,
    ) =>
      db.pool.query(
        `INSERT INTO issue_changes (id, issue_id, field, old_value, new_value, comment, created_at)
         VALUES ($1, $2, 'status', $3, $4, $5, $6)`,
        [randomUUID(), issueId, from, to, comment, at],
      );
    const closedAfter = async (
      branch: string,
      cve: string,
      pkg: string | null,
      pre: string,
      resolvedAt: string,
      comment: string | null,
    ) => {
      const id = await issue(branch, cve, pkg, 'closed', resolvedAt);
      await change(id, 'open', pre, comment, '2026-01-01T10:00:00Z');
      await change(id, pre, 'closed', null, '2026-01-02T10:00:00Z');
      return id;
    };

    await closedAfter(
      main,
      'CVE-2026-0001',
      'lodash',
      'false_positive',
      '2026-01-01T10:00:00Z',
      'not reachable',
    );
    const wontFix = await issue(
      main,
      'CVE-2026-0002',
      'minimist',
      'wont_fix',
      '2026-01-03T10:00:00Z',
    );
    await change(wontFix, 'open', 'wont_fix', 'accepted', '2026-01-03T10:00:00Z');
    await closedAfter(main, 'CVE-2026-0003', 'ansi', 'resolved', '2026-01-01T10:00:00Z', 'fixed');
    await closedAfter(
      release,
      'CVE-2026-0004',
      'tar',
      'false_positive',
      '2026-01-01T10:00:00Z',
      'rel',
    );
    await closedAfter(
      main,
      'CVE-2026-0005',
      'qs',
      'false_positive',
      '2026-01-01T10:00:00Z',
      'ignored',
    );
    await db.pool.query(
      `INSERT INTO vulnerability_decisions (id, project_id, package_name, vulnerability_id, status, comment, decided_by, decided_at)
       VALUES ($1, $2, 'qs', 'CVE-2026-0005', 'wont_fix', 'kept', $3, '2026-02-01T10:00:00Z')`,
      [randomUUID(), project, decider],
    );
    await closedAfter(
      main,
      'CVE-2026-0006',
      'yaml',
      'false_positive',
      '2026-01-01T10:00:00Z',
      'older',
    );
    const newer = await issue(main, 'CVE-2026-0006', 'yaml', 'wont_fix', '2026-03-01T10:00:00Z');
    await change(newer, 'open', 'wont_fix', 'newer', '2026-03-01T10:00:00Z');
    // No resolved_at (an issue triaged before the column was kept): decided at its updated_at.
    const undated = await issue(main, 'CVE-2026-0007', 'semver', 'false_positive', null);
    await db.pool.query(`UPDATE issues SET updated_at = '2026-04-01T10:00:00Z' WHERE id = $1`, [
      undated,
    ]);
    // No package name: no pair, so no decision.
    await closedAfter(main, 'CVE-2026-0008', null, 'wont_fix', '2026-01-01T10:00:00Z', 'unnamed');

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    const decisions = () =>
      db.pool.query(
        `SELECT package_name, vulnerability_id, branch_id, version_id, status, comment, decided_by,
                decided_at
           FROM vulnerability_decisions ORDER BY package_name`,
      );
    const { rows } = await decisions();
    const row = (
      pkg: string,
      cve: string,
      status: string,
      comment: string | null,
      by: string,
      at: string,
    ) => ({
      package_name: pkg,
      vulnerability_id: cve,
      branch_id: null,
      version_id: null,
      status,
      comment,
      decided_by: by,
      decided_at: new Date(at),
    });
    expect(rows).toEqual([
      row(
        'lodash',
        'CVE-2026-0001',
        'false_positive',
        'not reachable',
        user,
        '2026-01-01T10:00:00Z',
      ),
      row('minimist', 'CVE-2026-0002', 'wont_fix', 'accepted', user, '2026-01-03T10:00:00Z'),
      row('qs', 'CVE-2026-0005', 'wont_fix', 'kept', decider, '2026-02-01T10:00:00Z'),
      row('semver', 'CVE-2026-0007', 'false_positive', null, user, '2026-04-01T10:00:00Z'),
      row('yaml', 'CVE-2026-0006', 'wont_fix', 'newer', user, '2026-03-01T10:00:00Z'),
    ]);

    // Running the statement again changes nothing.
    const statement = readFileSync(
      path.join(MIGRATIONS_DIR, '0027_vulnerability_decisions_repair.sql'),
      'utf8',
    )
      .split('--> statement-breakpoint')
      .join(' ');
    await db.pool.query(statement);
    expect((await decisions()).rows).toEqual(rows);
  });

  it('adds the vendor ids of a match and clears every match mark (0028)', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo27 = migrationsUpTo(28); // 0000_extensions … 0027_vulnerability_decisions_repair
    try {
      await runMigrations(db.pool, upTo27.dir);
    } finally {
      upTo27.remove();
    }
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 28);
    await db.pool.query(
      `INSERT INTO vulnerability_matches (purl, vulnerability_id, severity)
       VALUES ('pkg:npm/lodash@4.17.15', 'CVE-2020-8203', 'high')`,
    );
    await db.pool.query(
      `INSERT INTO matched_packages (purl, dataset_digest)
       VALUES ('pkg:npm/lodash@4.17.15', 'sha256:${'a'.repeat(64)}')`,
    );

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    const { rows: matches } = await db.pool.query(
      `SELECT purl, vulnerability_id, vendor_ids FROM vulnerability_matches`,
    );
    expect(matches).toEqual([
      { purl: 'pkg:npm/lodash@4.17.15', vulnerability_id: 'CVE-2020-8203', vendor_ids: [] },
    ]);
    // Every package is matched again, so its match gets the vendor ids.
    const { rows: marks } = await db.pool.query(
      `SELECT purl, dataset_digest FROM matched_packages`,
    );
    expect(marks).toEqual([{ purl: 'pkg:npm/lodash@4.17.15', dataset_digest: '' }]);
    // A new match without the column gets none.
    await db.pool.query(
      `INSERT INTO vulnerability_matches (purl, vulnerability_id, severity)
       VALUES ('pkg:npm/lodash@4.17.15', 'CVE-2021-23337', 'high')`,
    );
    const { rows: added } = await db.pool.query(
      `SELECT vendor_ids FROM vulnerability_matches WHERE vulnerability_id = 'CVE-2021-23337'`,
    );
    expect(added).toEqual([{ vendor_ids: [] }]);
  });

  it('0029 gives each project with alert targets its day-one row', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo28 = migrationsUpTo(29); // 0000_extensions … 0028_vulnerability_vendor_ids
    try {
      await runMigrations(db.pool, upTo28.dir);
    } finally {
      upTo28.remove();
    }
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 29);
    const org = randomUUID();
    const [a, b, none] = [randomUUID(), randomUUID(), randomUUID()];
    const [aMain, aRelease] = [randomUUID(), randomUUID()];
    const [bMain, noneMain] = [randomUUID(), randomUUID()];
    const [aFirst, aLater, bTarget] = [randomUUID(), randomUUID(), randomUUID()];
    await db.pool.query(
      `INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-0029', 'Mig')`,
      [org],
    );
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name)
       VALUES ($1, $4, 'mig/a', 'A'), ($2, $4, 'mig/b', 'B'), ($3, $4, 'mig/none', 'None')`,
      [a, b, none, org],
    );
    await db.pool.query(
      `INSERT INTO branches (id, project_id, kind, name, is_main)
       VALUES ($1, $5, 'branch', 'main', true), ($2, $5, 'branch', 'release/1.x', false),
              ($3, $6, 'branch', 'main', true), ($4, $7, 'branch', 'main', true)`,
      [aMain, aRelease, bMain, noneMain, a, b, none],
    );
    // A's earliest target is not its first row; B's target has an item already emailed.
    await db.pool.query(
      `INSERT INTO vulnerability_alert_targets (id, project_id, branch_id, day_one, observed_at, seeded_at)
       VALUES ($1, $4, $5, false, '2026-11-03T10:00:00Z', '2026-11-03T11:00:00Z'),
              ($2, $4, $6, true, '2026-11-01T09:00:00Z', '2026-11-01T10:00:00Z'),
              ($3, $7, $8, true, '2026-11-02T08:00:00Z', '2026-11-02T09:00:00Z')`,
      [aLater, aFirst, bTarget, a, aRelease, aMain, b, bMain],
    );
    await db.pool.query(
      `INSERT INTO vulnerability_alert_items (id, target_id, vulnerability_id, baseline, found_at, kev_notified_at)
       VALUES ($1, $2, 'CVE-2021-44228', true, '2026-11-02T09:00:00Z', '2026-11-02T09:00:00Z')`,
      [randomUUID(), bTarget],
    );
    // The target columns of 0029: a later migration may add one.
    const memory = async () => ({
      targets: (
        await db.pool.query(
          `SELECT id, project_id, branch_id, version_id, day_one, observed_at, seeded_at
             FROM vulnerability_alert_targets ORDER BY id`,
        )
      ).rows,
      items: (await db.pool.query(`SELECT * FROM vulnerability_alert_items ORDER BY id`)).rows,
    });
    const before = await memory();

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    const { rows } = await db.pool.query(
      `SELECT project_id, day_one_at FROM vulnerability_alert_projects ORDER BY day_one_at`,
    );
    expect(rows).toEqual([
      { project_id: a, day_one_at: new Date('2026-11-01T09:00:00Z') },
      { project_id: b, day_one_at: new Date('2026-11-02T08:00:00Z') },
    ]);
    // The alert memory is unchanged: the emailed item stays marked.
    expect(await memory()).toEqual(before);
    expect(before.items).toMatchObject([{ kev_notified_at: new Date('2026-11-02T09:00:00Z') }]);
  });

  it('0030 adds items_checked_at, empty on existing targets', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo29 = migrationsUpTo(30); // 0000_extensions … 0029_vulnerability_alert_projects
    try {
      await runMigrations(db.pool, upTo29.dir);
    } finally {
      upTo29.remove();
    }
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 30);
    const [org, project, main, target] = [randomUUID(), randomUUID(), randomUUID(), randomUUID()];
    await db.pool.query(
      `INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-0030', 'Mig')`,
      [org],
    );
    await db.pool.query(
      `INSERT INTO projects (id, organization_id, key, name) VALUES ($1, $2, 'mig/a', 'A')`,
      [project, org],
    );
    await db.pool.query(
      `INSERT INTO branches (id, project_id, kind, name, is_main)
       VALUES ($1, $2, 'branch', 'main', true)`,
      [main, project],
    );
    await db.pool.query(
      `INSERT INTO vulnerability_alert_targets (id, project_id, branch_id, day_one, observed_at, seeded_at)
       VALUES ($1, $2, $3, true, '2026-11-01T09:00:00Z', '2026-11-01T10:00:00Z')`,
      [target, project, main],
    );

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);
    // Never scanned: the first pass after the upgrade reads the target's pairs once.
    const { rows } = await db.pool.query(
      `SELECT id, seeded_at, items_checked_at FROM vulnerability_alert_targets`,
    );
    expect(rows).toEqual([
      { id: target, seeded_at: new Date('2026-11-01T10:00:00Z'), items_checked_at: null },
    ]);
  });

  it('0040 adds organization tokens and token audit actors without altering existing rows', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo39 = migrationsUpTo(40); // 0000_extensions … 0039_task_checks
    try {
      await runMigrations(db.pool, upTo39.dir);
    } finally {
      upTo39.remove();
    }
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 40);
    const [org, user, personalId, auditId] = [
      randomUUID(),
      randomUUID(),
      randomUUID(),
      randomUUID(),
    ];
    await db.pool.query(
      `INSERT INTO organizations (id, key, name) VALUES ($1, 'mig-0040', 'Mig')`,
      [org],
    );
    await db.pool.query(`INSERT INTO users (id, username) VALUES ($1, 'mig0040')`, [user]);
    await db.pool.query(
      `INSERT INTO api_tokens (id, kind, user_id, name, prefix, secret_hash, scopes)
       VALUES ($1, 'personal', $2, 'pat', 'qlr_pat_abcd', '\\x00', '{read}')`,
      [personalId, user],
    );
    await db.pool.query(
      `INSERT INTO audit_events (id, seq, created_at, action, outcome, actor_type, actor_user_id, actor_username, prev_hash, hash)
       VALUES ($1, 1, now(), 'project.created', 'success', 'user', $2, 'mig0040', $3, $4)`,
      [auditId, user, '0'.repeat(64), 'a'.repeat(64)],
    );

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);

    const { rows: keptTokens } = await db.pool.query(
      `SELECT id, kind, user_id, organization_id, scopes FROM api_tokens WHERE id = $1`,
      [personalId],
    );
    expect(keptTokens).toEqual([
      { id: personalId, kind: 'personal', user_id: user, organization_id: null, scopes: ['read'] },
    ]);

    const { rows: keptAudits } = await db.pool.query(
      `SELECT actor_type, actor_user_id, actor_username, actor_token_id, prev_hash, hash
       FROM audit_events
       WHERE id = $1`,
      [auditId],
    );
    expect(keptAudits).toEqual([
      {
        actor_type: 'user',
        actor_user_id: user,
        actor_username: 'mig0040',
        actor_token_id: null,
        prev_hash: '0'.repeat(64),
        hash: 'a'.repeat(64),
      },
    ]);

    const orgTokenId = randomUUID();
    await db.pool.query(
      `INSERT INTO api_tokens (id, kind, organization_id, name, prefix, secret_hash, scopes)
       VALUES ($1, 'organization', $2, 'ci', 'qlr_org_abcd', '\\x00', '{read,projects:create}')`,
      [orgTokenId, org],
    );
    await db.pool.query(
      `INSERT INTO audit_events (id, seq, created_at, action, outcome, actor_type, actor_user_id, actor_username, actor_token_id, prev_hash, hash)
       VALUES ($1, 2, now(), 'project.created', 'success', 'token', NULL, 'ci', $2, $3, $4)`,
      [randomUUID(), orgTokenId, 'a'.repeat(64), 'b'.repeat(64)],
    );
  });

  it('0041 adds sso_username to identities without altering existing rows', async () => {
    const db = await createTestDatabase({ migrated: false });
    t = db;
    const upTo40 = migrationsUpTo(41); // 0000_extensions … 0040_organization_tokens
    try {
      await runMigrations(db.pool, upTo40.dir);
    } finally {
      upTo40.remove();
    }
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(journalLength() - 41);
    const [userId, connId, identityId] = [randomUUID(), randomUUID(), randomUUID()];
    await db.pool.query(`INSERT INTO users (id, username) VALUES ($1, 'mig0041')`, [userId]);
    await db.pool.query(
      `INSERT INTO sso_connections (id, name, protocol, config) VALUES ($1, 'Mig0041', 'oidc', '{}'::jsonb)`,
      [connId],
    );
    await db.pool.query(
      `INSERT INTO identities (id, connection_id, user_id, subject, linked_by)
       VALUES ($1, $2, $3, 'sub-mig0041', 'jit')`,
      [identityId, connId, userId],
    );

    await runMigrations(db.pool, MIGRATIONS_DIR);
    expect(await pendingMigrations(db.db, MIGRATIONS_DIR)).toBe(0);

    const { rows } = await db.pool.query(
      `SELECT id, connection_id, user_id, subject, linked_by, sso_username
       FROM identities WHERE id = $1`,
      [identityId],
    );
    expect(rows).toEqual([
      {
        id: identityId,
        connection_id: connId,
        user_id: userId,
        subject: 'sub-mig0041',
        linked_by: 'jit',
        sso_username: null,
      },
    ]);

    const otherUserId = randomUUID();
    await db.pool.query(`INSERT INTO users (id, username) VALUES ($1, 'mig0041-b')`, [otherUserId]);
    await db.pool.query(
      `INSERT INTO identities (id, connection_id, user_id, subject, linked_by, sso_username)
       VALUES ($1, $2, $3, 'sub-mig0041-b', 'jit', 'Mig@Example.com')`,
      [randomUUID(), connId, otherUserId],
    );
    await expect(
      db.pool.query(`UPDATE identities SET sso_username = '' WHERE id = $1`, [identityId]),
    ).rejects.toThrow(/identities_sso_username_length/);
  });
});
