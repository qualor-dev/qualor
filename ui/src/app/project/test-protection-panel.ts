import { NgTemplateOutlet } from '@angular/common';
import { Component, computed, inject, input, resource } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, ok } from '../api/api';
import { TEST_PROTECTION_ENGINE } from '../issues/test-protection';
import { compareCodeUnits } from '../shared/text';

/** The guard rules in the order the panel lists them, with the name each one is shown by. */
const RULES: { key: string; name: string }[] = [
  { key: 'guard:test-removed', name: $localize`:@@testProtection.rule.testRemoved:Tests removed` },
  {
    key: 'guard:test-skipped',
    name: $localize`:@@testProtection.rule.testSkipped:Tests switched off`,
  },
  {
    key: 'guard:assertions-removed',
    name: $localize`:@@testProtection.rule.assertionsRemoved:Assertions removed`,
  },
  {
    key: 'guard:suppression-added',
    name: $localize`:@@testProtection.rule.suppressionAdded:Suppressions added`,
  },
  {
    key: 'guard:analysis-config-changed',
    name: $localize`:@@testProtection.rule.analysisConfigChanged:Analysis narrowed or its configuration edited`,
  },
];
/** The statuses the panel counts as accepted: a person decided on the issue. */
const ACCEPTED = ['wont_fix', 'false_positive'] as const;
/** What "See the issues" lists: exactly what the panel counts, open or accepted. */
const LINK_STATUSES = ['open', ...ACCEPTED];

/**
 * What a merge request changed in its tests (test protection): the open and the accepted issues of
 * the `guard` engine on the branch, by rule, and a link to them. Nothing renders while the counts
 * load, when one read fails, or when the change has no such issue. `embedded` leaves the frame
 * and the h2 off, for the foot of the Task check card.
 */
@Component({
  selector: 'q-test-protection-panel',
  imports: [NgTemplateOutlet, RouterLink],
  host: { '[class.has-rules]': 'rules().length > 0' },
  templateUrl: './test-protection-panel.html',
  styleUrl: './test-protection-panel.css',
})
export class TestProtectionPanel {
  private readonly api = inject(Api);
  readonly projectId = input.required<string>();
  readonly branchId = input.required<string>();
  /** In the foot of the Task check card: no frame, an h3 (the host has `has-rules` when it shows). */
  readonly embedded = input(false);

  private readonly open = this.counts(() => ['open']);
  private readonly accepted = this.counts(() => [...ACCEPTED]);

  /** One line per rule that has any issue; a rule this list does not know follows by its key. */
  protected readonly rules = computed(() => {
    if (!this.open.hasValue() || !this.accepted.hasValue()) return [];
    const open = this.open.value();
    const accepted = this.accepted.value();
    const known = new Set(RULES.map((r) => r.key));
    const extra = [...new Set([...open.keys(), ...accepted.keys()])]
      .filter((key) => !known.has(key))
      .sort(compareCodeUnits)
      .map((key) => ({ key, name: key }));
    return [...RULES, ...extra]
      .map((r) => ({
        name: r.name,
        open: open.get(r.key) ?? 0,
        accepted: accepted.get(r.key) ?? 0,
      }))
      .filter((r) => r.open + r.accepted > 0);
  });
  protected readonly queryParams = computed(() => ({
    branch: this.branchId(),
    engine: TEST_PROTECTION_ENGINE,
    status: LINK_STATUSES,
  }));

  /** The guard issues of the branch with these statuses, counted by rule. */
  private counts(status: () => string[]) {
    return resource({
      params: () => ({ branchId: this.branchId(), status: status() }),
      loader: async ({ params }) => {
        const page = await ok(
          this.api.client.GET('/api/v0/issues', {
            params: {
              query: {
                branchId: params.branchId,
                engine: [TEST_PROTECTION_ENGINE],
                status: params.status as ('open' | 'wont_fix' | 'false_positive')[],
                facets: 'rule',
                limit: 1,
              },
            },
          }),
        );
        return new Map((page.facets?.rule ?? []).map((f) => [f.value, f.count]));
      },
    });
  }
}
