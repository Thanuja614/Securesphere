import { describe, expect, it } from 'vitest';
import { hasRequiredSigmaSections } from '../utils/sigmaRuleValidator';

describe('hasRequiredSigmaSections', () => {
  it('validates presence of title, detection, selection', () => {
    expect(hasRequiredSigmaSections('title: x\ndetection:\n  selection:\n    a: b')).toBe(true);
    expect(hasRequiredSigmaSections('title: missing')).toBe(false);
  });
});
