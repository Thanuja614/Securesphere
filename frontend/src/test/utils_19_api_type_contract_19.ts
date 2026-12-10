import { describe, expect, it } from 'vitest';
import type { PaginatedResponse } from '../types/api';

describe('PaginatedResponse contract #19', () => {
  it('preserves pagination metadata fields', () => {
    const page: PaginatedResponse<string> = { items: ['item-19'], total: 1, page: 1, page_size: 20, total_pages: 1 };
    expect(page.items).toHaveLength(1);
    expect(page.total_pages).toBe(1);
  });
});
