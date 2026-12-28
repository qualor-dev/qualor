/**
 * Display labels for the API's enum values (brief §7: every user-facing string goes through
 * i18n). Each label is a `$localize` message with a stable custom id, extracted with the template
 * messages by `pnpm --filter @qualor/ui i18n:extract`. An unknown value (a newer server) falls
 * back to the raw value, which is better than an empty cell.
 */
export type LabelKind =
  | 'severity'
  | 'quality'
  | 'kind'
  | 'status'
  | 'gate'
  | 'transition'
  | 'language'
  | 'metric'
  | 'role'
  | 'inheritedSource'
  | 'gateWarning'
  | 'auditOutcome'
  | 'auditActor'
  | 'auditBreak'
  | 'ssoProtocol'
  | 'engine'
  | 'licenseGroup'
  | 'verdict'
  | 'scope'
  | 'vulnSeverity'
  | 'decisionStatus'
  | 'vexReason';

const LABELS: Record<LabelKind, Record<string, string>> = {
  severity: {
    blocker: $localize`:@@label.severity.blocker:Blocker`,
    high: $localize`:@@label.severity.high:High`,
    medium: $localize`:@@label.severity.medium:Medium`,
    low: $localize`:@@label.severity.low:Low`,
    info: $localize`:@@label.severity.info:Info`,
  },
  quality: {
    security: $localize`:@@label.quality.security:Security`,
    reliability: $localize`:@@label.quality.reliability:Reliability`,
    maintainability: $localize`:@@label.quality.maintainability:Maintainability`,
    licensing: $localize`:@@label.quality.licensing:Licensing`,
  },
  kind: {
    issue: $localize`:@@label.kind.issue:Issue`,
    hotspot: $localize`:@@label.kind.hotspot:Security hotspot`,
  },
  status: {
    open: $localize`:@@label.status.open:Open`,
    resolved: $localize`:@@label.status.resolved:Resolved`,
    wont_fix: $localize`:@@label.status.wontFix:Won't fix`,
    false_positive: $localize`:@@label.status.falsePositive:False positive`,
    closed: $localize`:@@label.status.closed:Closed`,
  },
  gate: {
    passed: $localize`:@@label.gate.passed:Passed`,
    failed: $localize`:@@label.gate.failed:Failed`,
    error: $localize`:@@label.gate.error:Error`,
    none: $localize`:@@label.gate.none:No gate`,
  },
  transition: {
    open: $localize`:@@label.transition.open:Reopen`,
    resolved: $localize`:@@label.transition.resolved:Resolve`,
    wont_fix: $localize`:@@label.transition.wontFix:Won't fix`,
    false_positive: $localize`:@@label.transition.falsePositive:False positive`,
  },
  language: {
    typescript: $localize`:@@label.language.typescript:TypeScript`,
    javascript: $localize`:@@label.language.javascript:JavaScript`,
    java: $localize`:@@label.language.java:Java`,
    csharp: $localize`:@@label.language.csharp:C#`,
    python: $localize`:@@label.language.python:Python`,
    html: $localize`:@@label.language.html:HTML`,
    css: $localize`:@@label.language.css:CSS`,
    kotlin: $localize`:@@label.language.kotlin:Kotlin`,
    swift: $localize`:@@label.language.swift:Swift`,
    php: $localize`:@@label.language.php:PHP`,
    ruby: $localize`:@@label.language.ruby:Ruby`,
    go: $localize`:@@label.language.go:Go`,
    c: $localize`:@@label.language.c:C`,
    cpp: $localize`:@@label.language.cpp:C++`,
    '*': $localize`:@@label.language.any:Other engines`,
  },
  /** The `warnings` of a gate result (gates.md §5, §6; server gates/stage.ts, shared evaluate.ts). */
  gateWarning: {
    NEW_CODE_DEFINITION_FALLBACK: $localize`:@@gateWarning.definitionFallback:No earlier version was found for the new-code baseline; the last 30 days are new code instead.`,
    NEW_CODE_BASELINE_MISSING: $localize`:@@gateWarning.baselineMissing:The fixed new-code baseline no longer exists; the last 30 days are new code instead.`,
    BASELINE_ENDPOINT_UNAVAILABLE: $localize`:@@gateWarning.baselineEndpoint:The scanner could not ask the server for the new-code baseline.`,
    NEW_CODE_UNAVAILABLE: $localize`:@@gateWarning.newCodeUnavailable:New code could not be determined, so conditions on new code were not checked. Fetch the full history in CI (for example GIT_DEPTH: 0) or allow the baseline fetch.`,
    GATE_CONDITION_UNKNOWN_METRIC: $localize`:@@gateWarning.unknownMetric:A gate condition uses a metric this server no longer knows; it was skipped.`,
  },
  /** Organisation and project roles, the same in every edition (rbac-audit.md §17). */
  role: {
    instance_admin: $localize`:@@label.role.instanceAdmin:Instance admin`,
    admin: $localize`:@@label.role.admin:Organization admin`,
    project_admin: $localize`:@@label.role.projectAdmin:Project admin`,
    member: $localize`:@@label.role.member:Maintainer`,
    viewer: $localize`:@@label.role.viewer:Viewer`,
  },
  /** Where an inherited project role comes from (Project → Access). */
  inheritedSource: {
    instance_admin: $localize`:@@label.inheritedSource.instanceAdmin:Instance`,
    organization: $localize`:@@label.inheritedSource.organization:Organization`,
  },
  /** An audit event's outcome (rbac-audit.md §8). */
  auditOutcome: {
    success: $localize`:@@label.auditOutcome.success:Succeeded`,
    failure: $localize`:@@label.auditOutcome.failure:Failed`,
  },
  /** Who acted, when it was not a signed-in user (rbac-audit.md §9). */
  auditActor: {
    anonymous: $localize`:@@label.auditActor.anonymous:Not signed in`,
    system: $localize`:@@label.auditActor.system:Qualor`,
    token: $localize`:@@label.auditActor.token:Organization token`,
  },
  /** Why a verification of the audit chain failed (rbac-audit.md §10.3). */
  auditBreak: {
    hash_mismatch: $localize`:@@label.auditBreak.hashMismatch:the event was changed after it was recorded (its hash does not match)`,
    prev_mismatch: $localize`:@@label.auditBreak.prevMismatch:the event does not follow the one before it (its previous hash does not match)`,
    gap: $localize`:@@label.auditBreak.gap:an event before it is missing`,
    anchor_mismatch: $localize`:@@label.auditBreak.anchorMismatch:the oldest event does not continue from the retention anchor`,
  },
  /** The protocol of a single sign-on connection (sso-scim.md §4). */
  ssoProtocol: {
    oidc: $localize`:@@label.ssoProtocol.oidc:OpenID Connect`,
    saml: $localize`:@@label.ssoProtocol.saml:SAML`,
  },
  /** Engine ids are shown as they are, except Qualor's own (plan 6B-1) and the AI review's. */
  engine: {
    qualor: $localize`:@@label.engine.qualor:Qualor`,
    ai: $localize`:@@label.engine.ai:AI review`,
    guard: $localize`:@@label.engine.guard:Test protection`,
    architecture: $localize`:@@label.engine.architecture:Architecture`,
  },
  /** Qualor's licence groups (6M §3); the server sends their descriptions and members. */
  licenseGroup: {
    'network-copyleft': $localize`:@@label.licenseGroup.networkCopyleft:Network copyleft`,
    'strong-copyleft': $localize`:@@label.licenseGroup.strongCopyleft:Strong copyleft`,
    'weak-copyleft': $localize`:@@label.licenseGroup.weakCopyleft:Weak copyleft`,
    'non-commercial-or-source-available': $localize`:@@label.licenseGroup.nonCommercial:Non-commercial or source-available`,
  },
  /** The code a rule reports on (rule scope, 0.13). */
  scope: {
    main: $localize`:@@label.scope.main:Main code`,
    test: $localize`:@@label.scope.test:Test code`,
    all: $localize`:@@label.scope.all:All code`,
  },
  /** The organisation licence policy's verdict on a dependency (6M §8). */
  verdict: {
    allowed: $localize`:@@label.verdict.allowed:Allowed`,
    forbidden: $localize`:@@label.verdict.forbidden:Forbidden`,
    unknown: $localize`:@@label.verdict.unknown:Unknown`,
  },
  /** A dependency vulnerability's severity (vuln 2b). */
  vulnSeverity: {
    critical: $localize`:@@label.vulnSeverity.critical:Critical`,
    high: $localize`:@@label.vulnSeverity.high:High`,
    medium: $localize`:@@label.vulnSeverity.medium:Medium`,
    low: $localize`:@@label.vulnSeverity.low:Low`,
    unknown: $localize`:@@label.vulnSeverity.unknown:Unknown`,
  },
  /** A vulnerability decision's status (vuln 2b). */
  decisionStatus: {
    open: $localize`:@@label.decisionStatus.open:Open`,
    false_positive: $localize`:@@label.decisionStatus.falsePositive:Not affected`,
    wont_fix: $localize`:@@label.decisionStatus.wontFix:Won't fix`,
  },
  /** The VEX justification of a Not affected decision (vuln 2b). */
  vexReason: {
    component_not_present: $localize`:@@label.vexReason.componentNotPresent:The package is not in the build`,
    vulnerable_code_not_present: $localize`:@@label.vexReason.codeNotPresent:The vulnerable code is not in the build`,
    vulnerable_code_not_in_execute_path: $localize`:@@label.vexReason.notInExecutePath:The vulnerable code is never called`,
    vulnerable_code_cannot_be_controlled_by_adversary: $localize`:@@label.vexReason.cannotBeControlled:An attacker cannot control the input`,
    inline_mitigations_already_exist: $localize`:@@label.vexReason.mitigated:Another control already protects it`,
  },
  metric: {
    files: $localize`:@@metric.files:Files`,
    lines: $localize`:@@metric.lines:Lines`,
    ncloc: $localize`:@@metric.ncloc:Lines of code`,
    comment_lines: $localize`:@@metric.commentLines:Comment lines`,
    functions: $localize`:@@metric.functions:Functions`,
    classes: $localize`:@@metric.classes:Classes`,
    statements: $localize`:@@metric.statements:Statements`,
    complexity: $localize`:@@metric.complexity:Cyclomatic complexity`,
    cognitive_complexity: $localize`:@@metric.cognitiveComplexity:Cognitive complexity`,
    issues: $localize`:@@metric.issues:Issues`,
    blocker_issues: $localize`:@@metric.blockerIssues:Blocker issues`,
    high_issues: $localize`:@@metric.highIssues:High issues`,
    medium_issues: $localize`:@@metric.mediumIssues:Medium issues`,
    low_issues: $localize`:@@metric.lowIssues:Low issues`,
    info_issues: $localize`:@@metric.infoIssues:Info issues`,
    security_issues: $localize`:@@metric.securityIssues:Security issues`,
    reliability_issues: $localize`:@@metric.reliabilityIssues:Reliability issues`,
    maintainability_issues: $localize`:@@metric.maintainabilityIssues:Maintainability issues`,
    licensing_issues: $localize`:@@metric.licensingIssues:Licensing issues`,
    forbidden_licenses: $localize`:@@metric.forbiddenLicenses:Forbidden licences`,
    unknown_licenses_ratio: $localize`:@@metric.unknownLicensesRatio:Unknown licences`,
    accepted_issues: $localize`:@@metric.acceptedIssues:Won't fix issues`,
    false_positive_issues: $localize`:@@metric.falsePositiveIssues:False positive issues`,
    security_rating: $localize`:@@metric.securityRating:Security rating`,
    reliability_rating: $localize`:@@metric.reliabilityRating:Reliability rating`,
    lines_to_cover: $localize`:@@metric.linesToCover:Lines to cover`,
    uncovered_lines: $localize`:@@metric.uncoveredLines:Uncovered lines`,
    conditions_to_cover: $localize`:@@metric.conditionsToCover:Conditions to cover`,
    uncovered_conditions: $localize`:@@metric.uncoveredConditions:Uncovered conditions`,
    line_coverage: $localize`:@@metric.lineCoverage:Line coverage`,
    branch_coverage: $localize`:@@metric.branchCoverage:Condition coverage`,
    coverage: $localize`:@@metric.coverage:Coverage`,
    duplicated_lines: $localize`:@@metric.duplicatedLines:Duplicated lines`,
    duplicated_blocks: $localize`:@@metric.duplicatedBlocks:Duplicated blocks`,
    duplicated_lines_density: $localize`:@@metric.duplicatedLinesDensity:Duplicated lines (%)`,
  },
};

/** `new_coverage` → "Coverage on new code"; any other key → its label. */
export function label(kind: LabelKind, value: string | null | undefined): string {
  if (value === null || value === undefined) return '';
  if (kind === 'metric' && value.startsWith('new_')) {
    const base = LABELS.metric[value.slice(4)] ?? value.slice(4);
    return $localize`:@@metric.onNewCode:${base}:metric: on new code`;
  }
  // Own keys only: an engine id is external text, and "constructor" must not find a function.
  const labels = LABELS[kind];
  return Object.hasOwn(labels, value) ? (labels[value] ?? value) : value;
}
