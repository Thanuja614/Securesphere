import { describe, expect, it } from 'vitest';
import { maskTokenSnippet } from '../utils/auditTrailFormatter';

describe('maskTokenSnippet', () => {
  it('masks middle characters of tokens', () => {
    expect(maskTokenSnippet('abcd1234efgh5678')).toBe('abcd...5678');
    expect(maskTokenSnippet('short')).toBe('****');
  });
});
