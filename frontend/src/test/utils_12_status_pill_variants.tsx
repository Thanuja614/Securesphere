import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { StatusPill } from '../components/ui/StatusPill';

describe('StatusPill', () => {
  it('renders status label text', () => {
    render(<StatusPill status="contained" />);
    expect(screen.getByText('contained')).toBeInTheDocument();
  });
});
