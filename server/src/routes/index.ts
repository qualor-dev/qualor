import type { FastifyInstance } from 'fastify';
import type { RouteDeps } from '../app';
import { TransferSlots } from '../ingest/upload';
import { issueChangeCharge } from '../issues/rate-limit';
import { aiRoutes } from './ai';
import { analysisRoutes } from './analyses';
import { accountRoutes } from './account';
import { autoFixRoutes } from './auto-fix';
import { boardsLinkRoutes } from './boards-links';
import { boardsProjectRoutes } from './boards-projects';
import { authRoutes } from './auth';
import { branchRoutes } from './branches';
import { cleanupRoutes } from './cleanup';
import { dependencyRoutes } from './dependencies';
import { dependencyTrackBomRoutes } from './dependency-track-bom';
import { gateRoutes } from './gates';
import { githubWebhookRoutes } from './github-webhooks';
import { azureWebhookRoutes } from './azure-webhooks';
import { gitlabWebhookRoutes } from './gitlab-webhooks';
import { issueRoutes } from './issues';
import { issueStatusImportRoutes } from './issue-status-import';
import { licenseRoutes } from './license';
import { fixJobRoutes } from './fix-jobs';
import { fixSettingsRoutes } from './fix-settings';
import { fixRoutes } from './fixes';
import { jiraRoutes } from './jira';
import { jiraLinkRoutes } from './jira-links';
import { jiraProjectRoutes } from './jira-projects';
import { licensePolicyRoutes } from './license-policy';
import { llmSettingsRoutes } from './llm-settings';
import { mailSettingsRoutes } from './mail-settings';
import { mcpSettingsRoutes } from './mcp-settings';
import { oauthConsentRoutes } from './oauth';
import { measureRoutes } from './measures';
import { exportRoutes } from './exports';
import { newCodeRoutes } from './newcode';
import { notificationRoutes, unsubscribeRoutes } from './notifications';
import { organizationRoutes } from './organizations';
import { organizationTokenRoutes } from './organization-tokens';
import { packageRoutes } from './packages';
import { profileRoutes } from './profiles';
import { projectMemberRoutes } from './project-members';
import { projectRoutes } from './projects';
import { reviewRoutes } from './review';
import { setupChecklistRoutes } from './setup-checklist';
import { ruleRoutes } from './rules';
import { sbomUploadRoutes } from './sbom-upload';
import { scannerVulndbRoutes } from './scanner-vulndb';
import { systemRoutes } from './system';
import { taskCheckResultRoutes } from './task-check-result';
import { tokenRoutes } from './tokens';
import { userRoutes } from './users';
import { versionRoutes } from './versions';
import { vulndbRoutes, vulndbUploadRoutes } from './vulndb';
import { maliciousUploadRoutes } from './vulndb-malicious';
import { vulnerabilityRoutes } from './vulnerabilities';
import { repositorySetupRoutes } from './repository-setup';
import { scmConnectionRoutes } from './scm-connections';
import { webhookRoutes } from './webhooks';

export async function registerRoutes(app: FastifyInstance, deps: RouteDeps): Promise<void> {
  // Ruling G7: one bound per app on the issue changes of a user, shared by the routes that
  // change issues or act on them (llm.md §8.2).
  const chargeIssueChanges = issueChangeCharge();
  // S11, 6I-2: one bound per app on the uploads read at once, the reports, the review snapshots
  // and the SBOMs together (QUALOR_MAX_CONCURRENT_UPLOADS).
  const uploadSlots = new TransferSlots(deps.config.maxConcurrentUploads);
  const sbomParseSlots = new TransferSlots(1);
  await app.register(systemRoutes, { deps });
  await app.register(authRoutes, { prefix: '/api/v0', deps });
  await app.register(accountRoutes, { prefix: '/api/v0', deps });
  await app.register(userRoutes, { prefix: '/api/v0', deps });
  await app.register(tokenRoutes, { prefix: '/api/v0', deps });
  await app.register(notificationRoutes, { prefix: '/api/v0', deps });
  // Its own plugin: its body parsers (RFC 8058 forms, ignored) stay in its encapsulation context.
  await app.register(unsubscribeRoutes, { prefix: '/api/v0', deps });
  await app.register(organizationRoutes, { prefix: '/api/v0', deps });
  await app.register(organizationTokenRoutes, { prefix: '/api/v0', deps });
  await app.register(projectRoutes, { prefix: '/api/v0', deps });
  await app.register(projectMemberRoutes, { prefix: '/api/v0', deps });
  await app.register(branchRoutes, { prefix: '/api/v0', deps });
  await app.register(cleanupRoutes, { prefix: '/api/v0', deps });
  await app.register(analysisRoutes, { prefix: '/api/v0', deps, uploadSlots });
  await app.register(newCodeRoutes, { prefix: '/api/v0', deps });
  await app.register(measureRoutes, { prefix: '/api/v0', deps });
  await app.register(dependencyRoutes, { prefix: '/api/v0', deps });
  await app.register(versionRoutes, { prefix: '/api/v0', deps });
  await app.register(packageRoutes, { prefix: '/api/v0', deps });
  await app.register(exportRoutes, { prefix: '/api/v0', deps });
  // Its own plugin: its raw-stream body parsers stay in its encapsulation context (0.16 SBOM).
  await app.register(sbomUploadRoutes, {
    prefix: '/api/v0',
    deps,
    uploadSlots,
    parseSlots: sbomParseSlots,
  });
  await app.register(dependencyTrackBomRoutes, {
    deps,
    uploadSlots,
    parseSlots: sbomParseSlots,
  });
  await app.register(vulnerabilityRoutes, { prefix: '/api/v0', deps, chargeIssueChanges });
  await app.register(gateRoutes, { prefix: '/api/v0', deps });
  await app.register(issueRoutes, { prefix: '/api/v0', deps, chargeIssueChanges });
  await app.register(issueStatusImportRoutes, { prefix: '/api/v0', deps });
  await app.register(ruleRoutes, { prefix: '/api/v0', deps });
  await app.register(profileRoutes, { prefix: '/api/v0', deps });
  await app.register(webhookRoutes, { prefix: '/api/v0', deps });
  await app.register(scmConnectionRoutes, { prefix: '/api/v0', deps });
  await app.register(repositorySetupRoutes, { prefix: '/api/v0', deps });
  await app.register(llmSettingsRoutes, { prefix: '/api/v0', deps });
  await app.register(mailSettingsRoutes, { prefix: '/api/v0', deps });
  await app.register(mcpSettingsRoutes, { prefix: '/api/v0', deps });
  await app.register(vulndbRoutes, { prefix: '/api/v0', deps });
  // Plugins of their own: the raw-stream parsers stay in their encapsulation context.
  await app.register(vulndbUploadRoutes, { prefix: '/api/v0', deps });
  await app.register(maliciousUploadRoutes, { prefix: '/api/v0', deps });
  await app.register(scannerVulndbRoutes, { prefix: '/api/v0', deps });
  await app.register(oauthConsentRoutes, { prefix: '/api/v0', deps });
  await app.register(licenseRoutes, { prefix: '/api/v0', deps });
  await app.register(aiRoutes, { prefix: '/api/v0', deps, chargeIssueChanges });
  await app.register(autoFixRoutes, { prefix: '/api/v0', deps });
  await app.register(reviewRoutes, { prefix: '/api/v0', deps, uploadSlots });
  await app.register(taskCheckResultRoutes, { prefix: '/api/v0', deps });
  await app.register(licensePolicyRoutes, { prefix: '/api/v0', deps });
  await app.register(fixSettingsRoutes, { prefix: '/api/v0', deps });
  await app.register(fixRoutes, { prefix: '/api/v0', deps });
  // Its own plugin: the result route's body limit and the SCM runtime stay in its context.
  await app.register(fixJobRoutes, { prefix: '/api/v0', deps });
  await app.register(jiraRoutes, { prefix: '/api/v0', deps });
  await app.register(jiraProjectRoutes, { prefix: '/api/v0', deps });
  await app.register(jiraLinkRoutes, { prefix: '/api/v0', deps, chargeIssueChanges });
  await app.register(boardsProjectRoutes, { prefix: '/api/v0', deps });
  await app.register(boardsLinkRoutes, { prefix: '/api/v0', deps, chargeIssueChanges });
  await app.register(setupChecklistRoutes, { prefix: '/api/v0', deps });
  // Their own plugins: each one's raw-body JSON parser stays in its encapsulation context
  // (github.md §9).
  await app.register(githubWebhookRoutes, { deps });
  await app.register(gitlabWebhookRoutes, { deps });
  await app.register(azureWebhookRoutes, { deps });
}
