import { describe, expect, it } from 'vitest';
import { computePassPercentage } from '../utils/complianceFrameworkMap';

describe('computePassPercentage', () => {
  it('handles zero total and rounded percentage', () => {
    expect(computePassPercentage(0, 0)).toBe(0);
    expect(computePassPercentage(17, 20)).toBe(85);
  });
});
