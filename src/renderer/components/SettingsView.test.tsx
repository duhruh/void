import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import SettingsView from './SettingsView';
import type { AppConfig } from '../../main/config';

const mockConfig = {
  application: {
    start_minimized: false,
    launch_at_login: false,
    shortcut_quick_access: 'Alt+Space',
    shortcut_quick_create: 'Alt+Shift+Space',
    shortcut_pwgen: 'Alt+P',
    clipboard_purge_delay_seconds: 30,
  },
  appearance: {
    theme: 'dark',
    seasonal_effects: 'auto',
  },
  gopass_core: {
    executable_path: 'gopass',
    default_store: 'root',
    auto_sync_on_write: false,
    pwgen_args: '-s 24',
  },
} as unknown as AppConfig;

describe('SettingsView — Updates & About release notes', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.windowControl = {
      openExternal: vi.fn().mockResolvedValue(true),
    } as any;
    window.gopass = {
      getReleaseNotes: vi.fn().mockResolvedValue({
        ok: true,
        version: '3.5.0',
        tagName: 'v3.5.0',
        title: 'Void v3.5.0',
        body: '# Void v3.5.0\n\n- **Remote Sync**: Configure remotes everywhere.',
        url: 'https://github.com/duhruh/void/releases/tag/v3.5.0',
        allReleasesUrl: 'https://github.com/duhruh/void/releases',
      }),
    } as any;
  });

  it('loads and renders embedded release notes and opens external release links', async () => {
    render(
      <SettingsView
        config={mockConfig}
        onUpdateConfig={vi.fn().mockResolvedValue(undefined)}
        appVersion="3.5.0"
        onCheckForUpdates={vi.fn()}
        saveState="idle"
        initialCategory="updates"
      />
    );

    expect(await screen.findByTestId('release-notes-body')).toHaveTextContent(/Remote Sync/i);
    expect(window.gopass.getReleaseNotes).toHaveBeenCalledWith('3.5.0');

    fireEvent.click(screen.getByRole('button', { name: 'View on GitHub' }));
    await waitFor(() => {
      expect(window.windowControl.openExternal).toHaveBeenCalledWith(
        'https://github.com/duhruh/void/releases/tag/v3.5.0'
      );
    });

    fireEvent.click(screen.getByRole('button', { name: 'All Releases' }));
    await waitFor(() => {
      expect(window.windowControl.openExternal).toHaveBeenCalledWith(
        'https://github.com/duhruh/void/releases'
      );
    });
  });

  it('shows graceful fallback when offline or release notes fail to load', async () => {
    window.gopass.getReleaseNotes = vi.fn().mockResolvedValue({
      ok: false,
      version: '3.5.0',
      tagName: 'v3.5.0',
      url: 'https://github.com/duhruh/void/releases/tag/v3.5.0',
      allReleasesUrl: 'https://github.com/duhruh/void/releases',
      error: 'Offline',
    });

    render(
      <SettingsView
        config={mockConfig}
        onUpdateConfig={vi.fn().mockResolvedValue(undefined)}
        appVersion="3.5.0"
        onCheckForUpdates={vi.fn()}
        saveState="idle"
        initialCategory="updates"
      />
    );

    expect(await screen.findByText(/Could not load release notes inline/i)).toBeInTheDocument();
  });
});
