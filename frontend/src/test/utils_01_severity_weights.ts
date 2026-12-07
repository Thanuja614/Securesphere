import { describe, expect, it } from 'vitest';
import { compareSeverityDesc, SEVERITY_WEIGHT } from '../utils/severityWeights';

describe('severityWeights', () => {
  it('orders critical above high and info', () => {
    expect(SEVERITY_WEIGHT.critical).toBeGreaterThan(SEVERITY_WEIGHT.high);
    expect(compareSeverityDesc('info', 'critical')).toBeGreaterThan(0);
  });
});
