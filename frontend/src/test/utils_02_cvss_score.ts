import { describe, expect, it } from 'vitest';
import { cvssToSeverity } from '../utils/cvssScoreUtils';

describe('cvssToSeverity', () => {
  it('maps CVSS scores to severity labels', () => {
    expect(cvssToSeverity(9.8)).toBe('critical');
    expect(cvssToSeverity(7.5)).toBe('high');
    expect(cvssToSeverity(5.0)).toBe('medium');
    expect(cvssToSeverity(0)).toBe('info');
  });
});
