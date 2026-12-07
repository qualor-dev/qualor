import { SlicePipe } from '@angular/common';
import {
  Component,
  computed,
  DestroyRef,
  effect,
  inject,
  input,
  resource,
  signal,
} from '@angular/core';
import { Title } from '@angular/platform-browser';
import { RouterLink } from '@angular/router';
import { Api, ok } from '../api/api';
import { problemMessage } from '../api/errors';
import { Delta } from '../charts/delta';
import { Distribution, type DistributionItem } from '../charts/distribution';
import { LineChart, type ChartSeries } from '../charts/line-chart';
import { Rating } from '../charts/rating';
import { RingMeter, type RingStatus } from '../charts/ring';
import { Sparkline } from '../charts/sparkline';
import { LabelPipe } from '../i18n/label.pipe';
import { label } from '../i18n/labels';
import { DateTimePipe } from '../shared/date-time.pipe';
import { GateBadge } from '../shared/gate-badge';
import { Icon } from '../shared/icon';
import { MeasurePipe } from '../shared/measure.pipe';
import { TaskCheckCard } from './task-check-card';
import { TestProtectionPanel } from './test-protection-panel';
import { branchView, findBranch, mainBranchView } from './branches';
import { CurrentProject } from './current-project';
import {
  conditionStatusLabel,
  conditionTone,
  ignoredReasonLabel,
  operatorLabel,
  readGateResult,
} from './gate-result';

const SEVERITIES = ['blocker', 'high', 'medium', 'low', 'info'] as const;
const QUALITIES = ['security', 'reliability', 'maintainability'] as const;
/** The history the overview draws (api.md: at most 20 metrics per history request). */
const HISTORY_METRICS = [
  'issues',
  ...SEVERITIES.map((s) => `${s}_issues`),
  'coverage',
  'duplicated_lines_density',
  'ncloc',
];
const KPI_METRICS = ['coverage', 'issues', 'duplicated_lines_density', 'ncloc'] as const;
export type HistoryView = 'severity' | 'coverage' | 'duplicated_lines_density' | 'ncloc';
const RECENT = 5;
const TOP_RULES = 5;
const SPARK_POINTS = 12;

/**
 * A branch or merge request (brief §2.3, spec §7.1): the quality gate's verdict with every
 * condition, the new code, the overall KPIs with their change since the previous analysis, the
 * history, the open issues by severity and software quality, the recent analyses and where the
 * issues come from. The project overview is this page for the main branch, found through
 * `GET /projects/{id}`. The gate comes from the branch's last succeeded analysis
 * (`lastAnalysisId`), never from the newest one listed, which may be a failed or stale upload; the
 * analyses list only feeds the recent-analyses panel. Every resource is read through `hasValue()`:
 * `value()` throws in the error state.
 */
@Component({
  selector: 'q-branch-overview-page',
  imports: [
    DateTimePipe,
    Delta,
    Distribution,
    GateBadge,
    Icon,
    LabelPipe,
    LineChart,
    MeasurePipe,
    Rating,
    RingMeter,
    RouterLink,
    SlicePipe,
    Sparkline,
    TaskCheckCard,
    TestProtectionPanel,
  ],
  templateUrl: './branch-overview.page.html',
  styleUrl: './branch-overview.page.css',
})
export class BranchOverviewPage {
  private readonly api = inject(Api);
  readonly projectId = input.required<string>();
  /** Absent on the project overview: the main branch. */
  readonly branchId = input<string>();

  protected readonly branch = resource({
    params: () => ({ projectId: this.projectId(), branchId: this.branchId() }),
    loader: async ({ params }) =>
      params.branchId
        ? branchView(await findBranch(this.api, params.projectId, params.branchId))
        : mainBranchView(this.api, params.projectId),
  });
  protected readonly current = computed(() =>
    this.branch.hasValue() ? this.branch.value() : null,
  );
  private readonly branchKey = computed(() => this.current()?.id);

  constructor() {
    // The band names a branch or merge request that is not the main one (spec §7.1).
    const project = inject(CurrentProject);
    effect(() => {
      const branch = this.current();
      project.showBranch(branch && !branch.isMain ? branch : null);
    });
    inject(DestroyRef).onDestroy(() => project.showBranch(null));
    // The route's title says only "Branch": the tab names which one, and its project, once loaded.
    const title = inject(Title);
    effect(() => {
      const branch = this.current();
      if (!this.branchId() || !branch) return;
      title.setTitle([branch.title, project.current()?.name, 'Qualor'].filter(Boolean).join(' · '));
    });
  }

  /** The last succeeded analysis; `null` when the branch has none yet. */
  protected readonly analysis = resource({
    params: () => {
      const branch = this.current();
      return branch ? { analysisId: branch.lastAnalysisId } : undefined;
    },
    loader: async ({ params }) =>
      params.analysisId
        ? ok(
            this.api.client.GET('/api/v0/analyses/{id}', {
              params: { path: { id: params.analysisId } },
            }),
          )
        : null,
  });
  protected readonly measures = resource({
    params: () => this.branchKey(),
    loader: ({ params }) =>
      ok(
        this.api.client.GET('/api/v0/branches/{id}/measures', { params: { path: { id: params } } }),
      ),
  });
  protected readonly history = resource({
    params: () => this.branchKey(),
    loader: ({ params }) =>
      ok(
        this.api.client.GET('/api/v0/branches/{id}/measures/history', {
          params: { path: { id: params }, query: { metrics: HISTORY_METRICS.join(',') } },
        }),
      ),
  });
  /** The branch's analyses, newest first: the recent-analyses panel only. */
  protected readonly analyses = resource({
    params: () => this.branchKey(),
    loader: ({ params }) =>
      ok(
        this.api.client.GET('/api/v0/branches/{id}/analyses', {
          params: { path: { id: params }, query: { limit: 20 } },
        }),
      ),
  });
  /** The branch's succeeded analyses, newest first; null until the list loads. */
  private readonly done = computed(() =>
    this.analyses.hasValue()
      ? this.analyses.value().items.filter((a) => a.status === 'succeeded')
      : null,
  );
  /**
   * The history of the recent analyses alone (`from` the oldest of them): the whole history keeps
   * at most 1 000 evenly spread points, so on a long branch it may skip the analyses the table and
   * the deltas need. This one is a handful of points and never thinned out.
   */
  protected readonly recentHistory = resource({
    params: () => {
      const branch = this.branchKey();
      const rows = this.done()?.slice(0, RECENT + 1) ?? [];
      const from = rows[rows.length - 1]?.analysisDate;
      return branch && from ? { branch, from } : undefined;
    },
    loader: ({ params }) =>
      ok(
        this.api.client.GET('/api/v0/branches/{id}/measures/history', {
          params: {
            path: { id: params.branch },
            query: { metrics: KPI_METRICS.join(','), from: params.from },
          },
        }),
      ),
  });
  /** Each KPI metric's value per analysis id: the exact recent history over the whole one. */
  private readonly byAnalysis = computed(() => {
    const merged = new Map<string, Map<string, number | null>>();
    const add = (
      metric: string,
      points: readonly { analysisId: string; value: number | null }[],
    ) => {
      const values = merged.get(metric) ?? new Map<string, number | null>();
      for (const p of points) values.set(p.analysisId, p.value);
      merged.set(metric, values);
    };
    for (const metric of KPI_METRICS) add(metric, this.points().get(metric) ?? []);
    if (this.recentHistory.hasValue()) {
      for (const h of this.recentHistory.value()) add(h.metric, h.points);
    }
    return merged;
  });

  /** The analyzer and rule facets of the open issues: where the issues come from. */
  protected readonly sources = resource({
    params: () => this.branchKey(),
    loader: ({ params }) =>
      ok(
        this.api.client.GET('/api/v0/issues', {
          params: {
            query: { branchId: params, status: 'open', facets: 'engine,rule', limit: 1 },
          },
        }),
      ),
  });

  /** The latest analysis, `null` when the branch has none, `undefined` while unknown. */
  protected readonly latest = computed(() =>
    this.analysis.hasValue() ? this.analysis.value() : undefined,
  );
  /**
   * The project's versions, read only for a main branch that was never analysed: a project that
   * holds uploaded SBOMs has data to look at without a scan (0.16 SBOM). A failed read leaves it
   * at the plain message.
   */
  private readonly versions = resource({
    params: () => (this.latest() === null && this.current()?.isMain ? this.projectId() : undefined),
    loader: async ({ params }) =>
      (
        await ok(
          this.api.client.GET('/api/v0/projects/{id}/versions', {
            params: { path: { id: params }, query: { limit: 100 } },
          }),
        )
      ).items,
  });
  /** Whether an uploaded SBOM is a version of the project. */
  protected readonly holdsSbom = computed(
    () => this.versions.hasValue() && this.versions.value().some((v) => v.source === 'sbom'),
  );
  protected readonly gate = computed(() => readGateResult(this.latest()?.gateResult));
  /** The gate status to explain: the result's own, else the branch's. */
  protected readonly gateStatus = computed(
    () => this.gate()?.status ?? this.current()?.gateStatus ?? null,
  );
  /**
   * The gate's emblem: the whole ring with the status in its dot; hollow when no gate applies or
   * there is no result yet. It never pulses: the page reads the analyses once, so it cannot tell
   * that one runs now.
   */
  protected readonly emblemStatus = computed<RingStatus>(() => {
    const status = this.gateStatus();
    return status === 'passed' || status === 'failed' || status === 'error' ? status : 'none';
  });
  private readonly byMetric = computed(
    () =>
      new Map((this.measures.hasValue() ? this.measures.value() : []).map((m) => [m.metric, m])),
  );
  private readonly points = computed(() => {
    const history = this.history.hasValue() ? this.history.value() : [];
    return new Map(history.map((h) => [h.metric, h.points]));
  });

  private overallOf(metric: string): number | null {
    return this.byMetric().get(metric)?.overall ?? null;
  }
  /** The open issues of the branch, in the Open issues panel's head. */
  protected readonly issueTotal = computed(() => this.overallOf('issues'));

  protected readonly newCode = computed(() => ({
    coverage: this.byMetric().get('coverage')?.new ?? null,
    issues: this.byMetric().get('issues')?.new ?? null,
    duplications: this.byMetric().get('duplicated_lines_density')?.new ?? null,
    lines: this.byMetric().get('lines')?.new ?? null,
  }));
  protected readonly kpis = computed(() => {
    // The previous analysis: the second succeeded one listed, with its exact value; without the
    // list, the whole history's second-to-last point.
    const before = this.done()?.[1];
    return KPI_METRICS.map((metric) => {
      const points = this.points().get(metric) ?? [];
      const fallback = points[points.length - 2];
      const previous = before
        ? {
            value: this.byAnalysis().get(metric)?.get(before.id) ?? null,
            date: before.analysisDate,
          }
        : { value: fallback?.value ?? null, date: fallback?.date ?? null };
      return {
        metric,
        value: this.overallOf(metric),
        previous: previous.value,
        since: previous.date,
        spark: points.slice(-SPARK_POINTS).map((p) => p.value),
      };
    });
  });
  protected readonly ratings = computed(() => [
    {
      metric: 'security_rating',
      value: this.overallOf('security_rating'),
      label: label('quality', 'security'),
    },
    {
      metric: 'reliability_rating',
      value: this.overallOf('reliability_rating'),
      label: label('quality', 'reliability'),
    },
  ]);
  /** Null until the measures load: unknown counts are never shown as zeros. */
  protected readonly severityItems = computed<DistributionItem[] | null>(() =>
    !this.measures.hasValue()
      ? null
      : SEVERITIES.map((s) => ({
          key: s,
          label: label('severity', s),
          value: this.overallOf(`${s}_issues`) ?? 0,
          tone: s,
        })),
  );
  /**
   * The software qualities. Licensing (6M §7) only while the branch has licensing issues: the
   * server measures `forbidden_licenses` (0 included) on every analysis, so its presence says
   * nothing, and a "Licensing 0" on every branch would be noise.
   */
  protected readonly qualityItems = computed<DistributionItem[] | null>(() => {
    if (!this.measures.hasValue()) return null;
    const licensing = (this.overallOf('licensing_issues') ?? 0) > 0;
    return [...QUALITIES, ...(licensing ? (['licensing'] as const) : [])].map((q) => ({
      key: q,
      label: label('quality', q),
      value: this.overallOf(`${q}_issues`) ?? 0,
      tone: 'accent',
    }));
  });

  protected readonly view = signal<HistoryView>('severity');
  protected readonly views: { id: HistoryView; label: string }[] = [
    { id: 'severity', label: $localize`:@@overview.history.severity:Issues by severity` },
    { id: 'coverage', label: label('metric', 'coverage') },
    {
      id: 'duplicated_lines_density',
      label: $localize`:@@overview.history.duplications:Duplications`,
    },
    { id: 'ncloc', label: label('metric', 'ncloc') },
  ];
  protected readonly historySeries = computed<ChartSeries[]>(() => {
    const view = this.view();
    if (view === 'severity') {
      return SEVERITIES.map((s) => ({
        key: s,
        label: label('severity', s),
        tone: s,
        points: this.points().get(`${s}_issues`) ?? [],
      }));
    }
    return [
      {
        key: view,
        label: label('metric', view),
        tone: 'accent',
        points: this.points().get(view) ?? [],
      },
    ];
  });
  protected readonly historyMetric = computed(() =>
    this.view() === 'severity' ? 'issues' : this.view(),
  );

  /** Null until the analyses list loads, so "No analysis yet." is never said too early. */
  protected readonly recent = computed(() => {
    const done = this.done();
    if (!done) return null;
    const issues = this.byAnalysis().get('issues') ?? new Map<string, number | null>();
    const coverage = this.byAnalysis().get('coverage') ?? new Map<string, number | null>();
    return done.slice(0, RECENT).map((a, i) => {
      const older = done[i + 1];
      const count = issues.get(a.id) ?? null;
      const before = older ? (issues.get(older.id) ?? null) : null;
      return {
        id: a.id,
        date: a.analysisDate,
        revision: a.revision,
        gate: a.gateStatus,
        issues: count,
        // A row shows a change only: "No change" on every quiet analysis is noise.
        issuesBefore: before === count ? null : before,
        coverage: coverage.get(a.id) ?? null,
      };
    });
  });
  /** Null until the facets load. */
  private readonly facets = computed(() =>
    this.sources.hasValue() ? (this.sources.value().facets ?? {}) : null,
  );
  protected readonly engines = computed<DistributionItem[] | null>(
    () =>
      this.facets()?.engine?.map((f) => ({
        key: f.value,
        label: label('engine', f.value),
        value: f.count,
        tone: 'accent',
      })) ?? (this.facets() ? [] : null),
  );
  protected readonly topRules = computed(() =>
    [...(this.facets()?.rule ?? [])].sort((a, b) => b.count - a.count).slice(0, TOP_RULES),
  );

  /**
   * Metric names the template shows; computed here because `templates.test.ts` rejects a string
   * literal inside an interpolation (`{{ 'coverage' | label: 'metric' }}`).
   */
  protected readonly names = {
    issues: label('metric', 'issues'),
    coverage: label('metric', 'coverage'),
    newCoverage: label('metric', 'new_coverage'),
    newIssues: label('metric', 'new_issues'),
    newDuplications: label('metric', 'new_duplicated_lines_density'),
    newLines: label('metric', 'new_lines'),
  };

  /** A failed secondary load: the page still shows what it has, and says what is missing. */
  protected readonly loadError = computed(() => {
    const error = this.analysis.error() ?? this.measures.error();
    return error ? problemMessage(error) : null;
  });
  /** The history's own failure, shown in its panel instead of an empty chart. */
  protected readonly historyError = computed(() => {
    const error = this.history.error();
    return error ? problemMessage(error) : null;
  });
  protected readonly recentError = computed(() => {
    const error = this.analyses.error();
    return error ? problemMessage(error) : null;
  });
  protected readonly sourcesError = computed(() => {
    const error = this.sources.error();
    return error ? problemMessage(error) : null;
  });

  protected readonly problemMessage = problemMessage;
  protected readonly operatorLabel = operatorLabel;
  protected readonly ignoredReasonLabel = ignoredReasonLabel;
  protected readonly conditionStatusLabel = conditionStatusLabel;
  protected readonly conditionTone = conditionTone;
}
