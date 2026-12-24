import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import UpdateSplash from './UpdateSplash';
import type { UpdateStatus } from '../../main/updater';

describe('UpdateSplash Component', () => {
  let statusListener: ((status: UpdateStatus) => void) | null = null;

  beforeEach(() => {
    statusListener = null;
    window.gopass = {
      getVersion: vi.fn().mockResolvedValue('1.1.6'),
      getUpdateStatus: vi.fn().mockResolvedValue({
        phase: 'checking',
        currentVersion: '1.1.6',
        message: 'Checking for updates...',
      }),
      onUpdateStatus: vi.fn((cb: (status: UpdateStatus) => void) => {
        statusListener = cb;
        return () => {
          statusListener = null;
        };
      }),
    } as any;
  });

  it('renders neutral loading text by default and during boot loading', async () => {
    window.gopass.getUpdateStatus = vi.fn().mockResolvedValue({
      phase: 'idle',
      currentVersion: '1.1.6',
      message: 'Ready',
    });

    await act(async () => {
      render(<UpdateSplash isDarkMode={true} config={{ theme: { mode: 'dark', seasonal_effects: 'off' } } as any} />);
    });

    expect(screen.getByTestId('update-splash')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Void' })).toHaveAttribute('data-variant', 'aurora-tide');
    expect(screen.getByRole('img', { name: 'Void' })).toHaveAttribute('data-tone', 'spectral');
    expect(screen.getByText('v1.1.6')).toBeInTheDocument();
    expect(screen.getByText('Loading Void...')).toBeInTheDocument();
    expect(screen.queryByText('Checking for updates...')).not.toBeInTheDocument();

    await act(async () => {
      statusListener?.({
        phase: 'checking',
        currentVersion: '1.1.6',
        message: 'Loading Void...',
      });
    });

    expect(screen.getByText('Loading Void...')).toBeInTheDocument();
    expect(screen.queryByText('Checking for updates...')).not.toBeInTheDocument();
  });

  it('renders checking state with Void singularity mascot and version pill', async () => {
    await act(async () => {
      render(<UpdateSplash isDarkMode={true} config={{ theme: { mode: 'dark', seasonal_effects: 'off' } } as any} />);
    });

    expect(screen.getByTestId('update-splash')).toBeInTheDocument();
    const mascot = screen.getByRole('img', { name: 'Void' });
    expect(mascot).toHaveAttribute('data-variant', 'aurora-tide');
    expect(mascot).toHaveAttribute('data-speed', 'crisp');
    expect(mascot).toHaveAttribute('data-tone', 'spectral');
    expect(screen.getByText('v1.1.6')).toBeInTheDocument();
    expect(screen.getByText('Checking for updates...')).toBeInTheDocument();
  });

  it('transitions through downloading, ready, installing, up-to-date, and error phases', async () => {
    await act(async () => {
      render(<UpdateSplash isDarkMode={true} config={{ theme: { mode: 'dark', seasonal_effects: 'off' } } as any} />);
    });

    expect(statusListener).toBeTruthy();

    await act(async () => {
      statusListener?.({
        phase: 'downloading',
        currentVersion: '1.1.6',
        targetVersion: '1.2.0',
        progress: 64,
        message: 'Downloading Void v1.2.0...',
      });
    });
    expect(screen.getByText('Downloading Void v1.2.0...')).toBeInTheDocument();
    expect(screen.getByTestId('splash-progress-percent')).toHaveTextContent('64%');
    expect(screen.getByTestId('splash-progress-bar')).toHaveStyle({ width: '64%' });

    await act(async () => {
      statusListener?.({
        phase: 'downloading',
        currentVersion: '1.1.6',
        targetVersion: '1.2.0',
        progress: 78,
        message: 'Applying patch & verifying Void v1.2.0...',
      });
    });
    expect(screen.getByText('Applying patch & verifying Void v1.2.0...')).toBeInTheDocument();
    expect(screen.getByTestId('splash-progress-percent')).toHaveTextContent('78%');
    expect(screen.getByTestId('splash-progress-bar')).toHaveStyle({ width: '78%' });

    await act(async () => {
      statusListener?.({
        phase: 'ready',
        currentVersion: '1.1.6',
        targetVersion: '1.2.0',
        progress: 100,
        message: 'Update ready — preparing restart...',
      });
    });
    expect(screen.getByText('Update ready — preparing restart...')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Void' })).toHaveAttribute('data-speed', 'calm');
    expect(screen.queryByTestId('splash-progress-bar')).not.toBeInTheDocument();
    expect(screen.getByTestId('splash-progress-complete')).toBeInTheDocument();

    await act(async () => {
      statusListener?.({
        phase: 'installing',
        currentVersion: '1.1.6',
        targetVersion: '1.2.0',
        progress: 100,
        message: 'Applying update & restarting...',
      });
    });
    expect(screen.getByText('Applying update & restarting...')).toBeInTheDocument();

    await act(async () => {
      statusListener?.({
        phase: 'up-to-date',
        currentVersion: '1.1.6',
        message: 'Opening your vault...',
      });
    });
    expect(screen.getByText('Opening your vault...')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Void' })).toHaveAttribute('data-speed', 'calm');

    await act(async () => {
      statusListener?.({
        phase: 'error',
        currentVersion: '1.1.6',
        message: 'Offline — opening your vault...',
      });
    });
    expect(screen.getByText('Offline — opening your vault...')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Void' })).toHaveAttribute('data-tone', 'alert');
  });

  it('shows version transition and animated loading bar during installing and post-update messages', async () => {
    await act(async () => {
      render(<UpdateSplash isDarkMode={true} config={{ theme: { mode: 'dark', seasonal_effects: 'off' } } as any} />);
    });

    await act(async () => {
      statusListener?.({
        phase: 'installing',
        currentVersion: '1.1.6',
        targetVersion: '1.2.0',
        progress: 100,
        message: 'Applying update & restarting...',
      });
    });
    expect(screen.getByText('v1.1.6 → v1.2.0')).toBeInTheDocument();
    expect(screen.getByText('Applying update & restarting...')).toBeInTheDocument();
    expect(screen.getByTestId('splash-progress-indeterminate')).toBeInTheDocument();

    await act(async () => {
      statusListener?.({
        phase: 'installing',
        currentVersion: '1.2.0',
        targetVersion: '1.2.0',
        progress: 100,
        message: 'Finalizing Void v1.2.0...',
      });
    });
    expect(screen.getByText('v1.2.0')).toBeInTheDocument();
    expect(screen.getByText('Finalizing Void v1.2.0...')).toBeInTheDocument();
    expect(screen.getByTestId('splash-progress-indeterminate')).toBeInTheDocument();

    await act(async () => {
      statusListener?.({
        phase: 'up-to-date',
        currentVersion: '1.2.0',
        progress: 100,
        message: 'Updated to Void v1.2.0!',
      });
    });
    expect(screen.getByText('Updated to Void v1.2.0!')).toBeInTheDocument();
    expect(screen.queryByTestId('splash-progress-indeterminate')).not.toBeInTheDocument();
  });
});
