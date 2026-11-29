import { describe, expect, it } from 'vitest';
import { conditionText, failsWhen, metricLabel, metricValue } from './text';

describe('gate wording', () => {
  it('labels metrics, new-code ones with "on new code"', () => {
    expect(metricLabel('new_coverage')).toBe('Coverage on new code');
    expect(metricLabel('coverage')).toBe('Coverage');
    expect(metricLabel('no_such_metric')).toBe('no_such_metric');
  });

  it('shows values by type', () => {
    expect(metricValue('new_coverage', 61.5)).toBe('61.5%');
    expect(metricValue('new_coverage', 80)).toBe('80%');
    expect(metricValue('new_reliability_rating', 3)).toBe('C');
    expect(metricValue('new_coverage', null)).toBe('no value');
    expect(metricValue('no_such_metric', 2.25)).toBe('2.3');
  });

  it('words the operator', () => {
    expect(failsWhen({ metric: 'new_coverage', operator: 'lt', threshold: 80 })).toBe(
      'less than 80%',
    );
    expect(failsWhen({ metric: 'new_issues', operator: 'gt', threshold: 0 })).toBe(
      'greater than 0',
    );
    expect(failsWhen({ metric: 'new_reliability_rating', operator: 'gt', threshold: 1 })).toBe(
      'worse than A',
    );
  });

  it('writes a condition as one line', () => {
    expect(
      conditionText({ metric: 'new_coverage', operator: 'lt', threshold: 80, value: 61.5 }),
    ).toBe('Coverage on new code: 61.5% (fails when less than 80%)');
    expect(
      conditionText({ metric: 'new_reliability_rating', operator: 'gt', threshold: 1, value: 3 }),
    ).toBe('Reliability rating on new code: C (fails when worse than A)');
    expect(
      conditionText({ metric: 'new_coverage', operator: 'lt', threshold: 80, value: null }),
    ).toBe('Coverage on new code: no value (fails when less than 80%)');
    expect(conditionText({ metric: 'mystery', operator: 'gt', threshold: 1, value: 2 })).toBe(
      'mystery: 2 (fails when greater than 1)',
    );
  });
});
