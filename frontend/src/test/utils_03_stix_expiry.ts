import { describe, expect, it } from 'vitest';
import { isIndicatorExpired } from '../utils/stixIndicatorUtils';

describe('isIndicatorExpired', () => {
  it('detects past vs null timestamps', () => {
    expect(isIndicatorExpired(null)).toBe(false);
    expect(isIndicatorExpired('2020-01-01T00:00:00Z', Date.parse('2026-01-01T00:00:00Z'))).toBe(true);
  });
});
