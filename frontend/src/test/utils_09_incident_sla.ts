import { describe, expect, it } from 'vitest';
import { computeMinutesRemaining } from '../utils/incidentSlaTimer';

describe('computeMinutesRemaining', () => {
  it('clamps expired SLA deadlines to zero', () => {
    expect(computeMinutesRemaining('2026-01-01T00:00:00Z', Date.parse('2026-01-01T01:00:00Z'))).toBe(0);
  });
});
