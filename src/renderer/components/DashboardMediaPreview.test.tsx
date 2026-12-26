vi.mock('pdfjs-dist/build/pdf.worker.min.mjs?raw', () => ({ default: '' }));

vi.mock('react-pdf', () => ({
  Document: ({ children }: any) => <div data-testid="mock-pdf-document">{children}</div>,
  Page: ({ pageNumber }: any) => <div data-testid="mock-pdf-page">Page {pageNumber}</div>,
  pdfjs: { GlobalWorkerOptions: { workerSrc: '' } },
}));

import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';
import Dashboard from './Dashboard';

describe('Dashboard binary media & markdown previews', () => {
  const mockConfig = {
    version: '1.0.0',
    application: {
      start_at_login: false,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 45,
      global_hotkey: 'Ctrl+Shift+P',
      show_dashboard_on_startup: true,
      default_home_view: 'vault',
      shortcut_copy_password: 'Control+C',
      shortcut_copy_username: 'Alt+U',
      shortcut_copy_totp: 'Alt+O',
      shortcut_edit_secret: 'Alt+E',
      global_pwgen_hotkey: 'CommandOrControl+Shift+G',
      pwgen_arguments: '20',
    },
    gopass_core: {
      executable_path: 'gopass',
      auto_sync_on_write: true,
      default_store: 'root',
    },
    theme: { mode: 'system', seasonal_effects: 'off' },
  } as any;

  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  beforeEach(() => {
    vi.clearAllMocks();
    URL.createObjectURL = vi.fn(() => 'blob:mock-media-url');
    URL.revokeObjectURL = vi.fn();

    const store: Record<string, string> = {};
    Object.defineProperty(window, 'localStorage', {
      value: {
        getItem: vi.fn((k: string) => store[k] || null),
        setItem: vi.fn((k: string, v: string) => { store[k] = String(v); }),
        removeItem: vi.fn((k: string) => { delete store[k]; }),
        clear: vi.fn(() => { for (const k in store) delete store[k]; }),
        length: 0,
        key: vi.fn(() => null),
      },
      writable: true,
      configurable: true,
    });

    window.clipboard = undefined as any;
    window.vault = undefined;
    window.windowControl = undefined as any;
    window.config = {
      get: vi.fn().mockResolvedValue(mockConfig),
      save: vi.fn().mockResolvedValue(undefined),
    } as any;
  });

  afterEach(() => {
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  });

  it('renders an inline audio player with controls for .mp3 vault entries', async () => {
    const mp3Base64 = btoa('ID3\x03\x00\x00\x00\x00\x00\x00demo-audio');
    window.gopass = {
      listSecrets: vi.fn().mockResolvedValue(['media/voice-note.mp3']),
      showSecret: vi.fn().mockResolvedValue({
        password: '[Void Secure File]',
        metadata: { filename: 'voice-note.mp3', mimeType: 'audio/mpeg' },
        rawBody: '',
      }),
      insertSecret: vi.fn(),
      deleteSecret: vi.fn(),
      moveSecret: vi.fn(),
      moveSecrets: vi.fn(),
      syncSecrets: vi.fn(),
      listMounts: vi.fn().mockResolvedValue([{ alias: 'root', path: '/mock/root', isRoot: true }]),
      addMount: vi.fn(),
      removeMount: vi.fn(),
      readBinarySecret: vi.fn().mockResolvedValue(mp3Base64),
      importBinarySecret: vi.fn(),
      exportBinarySecret: vi.fn(),
      getVersion: vi.fn().mockResolvedValue('3.3.8'),
      checkForUpdates: vi.fn().mockResolvedValue({ updateAvailable: false }),
      installUpdate: vi.fn(),
      onUpdateProgress: vi.fn().mockReturnValue(vi.fn()),
    };

    const { container } = render(<Dashboard config={mockConfig} setConfig={vi.fn()} />);
    const item = await screen.findByText(/voice-note\.mp3/i);
    fireEvent.click(item);

    await screen.findByText('audio/mpeg (decrypted in RAM)');
    const audioEl = container.querySelector('audio');
    expect(audioEl).not.toBeNull();
    expect(audioEl).toHaveAttribute('controls');
    expect(audioEl).toHaveAttribute('src', 'blob:mock-media-url');
  });

  it('renders an inline video player with controls for .mp4 vault entries', async () => {
    const mp4Bytes = '\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2';
    const mp4Base64 = btoa(mp4Bytes);
    window.gopass = {
      listSecrets: vi.fn().mockResolvedValue(['media/clip.mp4']),
      showSecret: vi.fn().mockResolvedValue({
        password: '[Void Secure File]',
        metadata: { filename: 'clip.mp4', mimeType: 'video/mp4' },
        rawBody: '',
      }),
      insertSecret: vi.fn(),
      deleteSecret: vi.fn(),
      moveSecret: vi.fn(),
      moveSecrets: vi.fn(),
      syncSecrets: vi.fn(),
      listMounts: vi.fn().mockResolvedValue([{ alias: 'root', path: '/mock/root', isRoot: true }]),
      addMount: vi.fn(),
      removeMount: vi.fn(),
      readBinarySecret: vi.fn().mockResolvedValue(mp4Base64),
      importBinarySecret: vi.fn(),
      exportBinarySecret: vi.fn(),
      getVersion: vi.fn().mockResolvedValue('3.3.8'),
      checkForUpdates: vi.fn().mockResolvedValue({ updateAvailable: false }),
      installUpdate: vi.fn(),
      onUpdateProgress: vi.fn().mockReturnValue(vi.fn()),
    };

    const { container } = render(<Dashboard config={mockConfig} setConfig={vi.fn()} />);
    const item = await screen.findByText(/clip\.mp4/i);
    fireEvent.click(item);

    await screen.findByText('video/mp4 (decrypted in RAM)');
    const videoEl = container.querySelector('video');
    expect(videoEl).not.toBeNull();
    expect(videoEl).toHaveAttribute('controls');
    expect(videoEl).toHaveAttribute('src', 'blob:mock-media-url');
  });
});
