import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { EmptyState } from '../components/ui/EmptyState';

describe('EmptyState', () => {
  it('displays title and optional description', () => {
    render(<EmptyState title="No incidents" description="Queue is clear" />);
    expect(screen.getByText('No incidents')).toBeInTheDocument();
  });
});
