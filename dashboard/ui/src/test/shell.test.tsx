import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ThemeProvider } from '../lib/ThemeProvider';
import { Sidebar } from '../shell/Sidebar';

function renderSidebar() {
  return render(
    <ThemeProvider>
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <Sidebar />
        </MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>,
  );
}

describe('Sidebar', () => {
  beforeEach(() => {
    document.documentElement.dataset.theme = 'dark';
    localStorage.clear();
  });
  afterEach(() => vi.restoreAllMocks());

  it('lists every screen and links to the classic dashboard', () => {
    renderSidebar();
    for (const label of ['Overview', 'Storyboard', 'Sources', 'Plans & schedule', 'Vulnerability scanning', 'Health']) {
      expect(screen.getByRole('link', { name: new RegExp(label) })).toBeInTheDocument();
    }
    expect(screen.getByRole('link', { name: /Classic dashboard/ })).toHaveAttribute('href', '/classic');
    expect(screen.queryByText(/training/i)).not.toBeInTheDocument();
  });

  it('switches theme and remembers it', () => {
    renderSidebar();
    fireEvent.click(screen.getByRole('button', { name: /Light/ }));
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(localStorage.getItem('logsim-theme')).toBe('light');
    expect(screen.getByRole('button', { name: /Light/ })).toHaveAttribute('aria-pressed', 'true');
  });
});
