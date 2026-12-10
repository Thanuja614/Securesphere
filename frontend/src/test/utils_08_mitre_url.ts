import { describe, expect, it } from 'vitest';
import { buildMitreUrl } from '../utils/mitreAttackLookup';

describe('buildMitreUrl', () => {
  it('formats sub-technique URLs properly', () => {
    expect(buildMitreUrl('t1110.001')).toBe('https://attack.mitre.org/techniques/T1110/001/');
  });
});
