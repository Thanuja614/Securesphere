import { describe, expect, it } from 'vitest';
import { formatByteVolume } from '../utils/pcapFlowFormatter';

describe('formatByteVolume', () => {
  it('formats bytes, KB, and MB cleanly', () => {
    expect(formatByteVolume(512)).toBe('512 B');
    expect(formatByteVolume(2048)).toBe('2.0 KB');
    expect(formatByteVolume(2 * 1024 * 1024)).toBe('2.00 MB');
  });
});
