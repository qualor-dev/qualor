import type {
  GateResult,
  IssueKind,
  Quality,
  ReportFinding,
  RuleScope,
  Severity,
} from '@qualor/shared';

/** A rule as the ingestion stages need it (rules.* after the catalog upsert). */
export interface ResolvedRule {
  id: string;
  key: string;
  engineId: string;
  defaultSeverity: Severity;
  quality: Quality;
  kind: IssueKind;
  cwe: readonly number[];
  /**
   * The code the rule reports on as this report's own metadata says (0.13), null when it says
   * nothing (all code). Never the stored `rules.scope`, which another report may have set.
   */
  reportScope: RuleScope | null;
}

type ReportLocation = NonNullable<ReportFinding['location']>;

/**
 * A report finding, or one the server makes (6M §6: a licence finding on a lockfile entry the
 * scanner gave no line, which has a path and no line, as a report finding never does).
 */
export type IngestedFinding = Omit<ReportFinding, 'location'> & {
  location: (Omit<ReportLocation, 'startLine'> & { startLine?: number }) | null;
};

/**
 * A finding that survived the profile filter, with its rule and effective severity: a report
 * finding (rules stage) or one the server made (the licence policy stage).
 */
export interface AcceptedFinding {
  /** Position in `report.findings`; a server finding continues after the last report finding. */
  index: number;
  finding: IngestedFinding;
  rule: ResolvedRule;
  /** Profile `severity_override`, else the finding's own severity, else the rule default. */
  severity: Severity;
  /** data-model.md §5.1, computed over ALL report findings (before filtering). */
  fingerprint: string;
  /**
   * The package of a Trivy finding (vuln plan 2b, D2: vulnerabilities/trivy-issues.ts
   * `packageNameOf`), which keys its vulnerability decision; null for every other finding.
   */
  packageName: string | null;
}

/** Measure values keyed like gate metrics: `coverage` (overall) and `new_coverage` (new). */
export type MeasureValues = Record<string, number | null>;

/**
 * Values one stage hands to the next, inside one ingestion transaction. Each field is set by
 * exactly one stage (in `DEFAULT_STAGES` order) and read by later ones via {@link requireState}.
 */
export interface IngestionState {
  /**
   * Set by the rules stage: the findings that become (or match) issues. The stages of the server's
   * own engines append theirs (dependencies/findings.ts).
   */
  findings?: readonly AcceptedFinding[];
  /**
   * Each stage of a server engine (rules/server-engines.ts) appends its engine when it judged the
   * report's whole inventory, so tracking may close its issues that were not found again. A report's own entry for one of them never counts.
   */
  serverOkEngines?: readonly string[];
  /**
   * Set by the malicious packages stage: the inventory entries it made an issue of
   * (dependencies/findings.ts `entryKey`).
   */
  maliciousEntries?: ReadonlySet<string>;
  /** Set by the measures stage. */
  measures?: MeasureValues;
  /** Set by the gate stage. The hook later stages (webhooks, server step 13) read. */
  gate?: GateResult;
  /**
   * Set by the webhook stage: the `finished_at` the analysis is stored with, so the payload it
   * enqueues matches `GET /analyses/{id}` exactly. Without it, ingestion uses the time it stores.
   */
  finishedAt?: Date;
}

/** A stage-ordering bug, never a report problem: thrown as a plain Error (retried, then dead). */
export function requireState<K extends keyof IngestionState>(
  state: IngestionState,
  key: K,
): NonNullable<IngestionState[K]> {
  const value = state[key];
  if (value === undefined) throw new Error(`ingestion state "${key}" is not set yet`);
  return value as NonNullable<IngestionState[K]>;
}
