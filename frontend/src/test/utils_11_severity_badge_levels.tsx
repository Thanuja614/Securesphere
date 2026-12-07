import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { SeverityBadge } from '../components/ui/SeverityBadge';

describe('SeverityBadge variants', () => {
  it.each(['critical', 'high', 'medium', 'low', 'info'] as const)('renders %s badge', (lvl) => {
    render(<SeverityBadge severity={lvl} />);
    expect(screen.getByText(lvl)).toBeInTheDocument();
  });
});
