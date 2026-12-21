import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import VoidDrop from './VoidDrop';
import type { AppConfig } from '../../main/config';

function makeResponse(status: number, body: any): Response {
  const text = body === undefined ? '' : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    text: vi.fn().mockResolvedValue(text),
    json: vi.fn().mockResolvedValue(body),
  } as unknown as Response;
}

describe('VoidDrop Component', () => {
  const baseConfig: AppConfig = {
    version: '1.1.6',
    application: {
      start_at_login: false,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 30,
      global_hotkey: 'Ctrl+Shift+P',
      show_dashboard_on_startup: true,
      shortcut_copy_password: 'Control+C',
      shortcut_copy_username: 'Alt+U',
      shortcut_copy_totp: 'Alt+O',
      shortcut_edit_secret: 'Alt+E',
      global_pwgen_hotkey: 'Ctrl+Shift+G',
      pwgen_arguments: '20',
    },
    gopass_core: {
      executable_path: 'gopass',
      auto_sync_on_write: true,
      default_store: 'root',
    },
    theme: {
      mode: 'dark',
      profile: 'custom',
      allow_dynamic_system_accent: false,
      custom_profile_seed: {
        light: { seed_color: '#6750A4', tokens: {} },
        dark: { seed_color: '#D0BCFF', tokens: {} },
      },
    },
    developer: {
      signaling_database_url: 'https://test-rtdb.firebaseio.com/',
      signaling_api_key: '',
    },
    void_drops: [],
  };

  beforeEach(() => {
    vi.clearAllMocks();
    (window as any).config = {
      loadConfig: vi.fn().mockResolvedValue(baseConfig),
      saveConfig: vi.fn().mockResolvedValue(undefined),
      onConfigChanged: vi.fn().mockReturnValue(vi.fn()),
    };
    (window as any).clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    };
    (window as any).gpg = {
      check: vi.fn().mockResolvedValue({ available: true, version: 'gpg 2.4.5', secretKeyCount: 1, publicKeyCount: 2 }),
      listKeys: vi.fn().mockResolvedValue([{ keyId: '60F4A2597C4CA693', uid: 'David <d@duhruh.me>' }]),
      sign: vi.fn().mockResolvedValue('clearsig'),
      signDetached: vi.fn().mockResolvedValue('-----BEGIN PGP SIGNATURE-----\nTEST\n-----END PGP SIGNATURE-----'),
      encrypt: vi.fn().mockResolvedValue('encrypted'),
      readFileBase64: vi.fn().mockResolvedValue(''),
    };
    (window as any).windowControl = {
      onSystemResume: vi.fn().mockReturnValue(vi.fn()),
    };
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('shows signaling auth error banner when Firebase returns 401', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(401, { error: 'Permission denied' }));
    vi.stubGlobal('fetch', fetchMock);

    render(<VoidDrop config={baseConfig} />);

    expect(await screen.findByText('Signaling Auth Error (401)')).toBeInTheDocument();
    expect(screen.getByText(/Signaling database rejected request \(HTTP 401\)/i)).toBeInTheDocument();
  });

  it('creates a GPG-signed text drop cleanly and calls signDetached once', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    render(<VoidDrop config={baseConfig} />);

    await screen.findByText(/Signaling Connected/i);

    const textarea = screen.getByPlaceholderText('Paste raw text or note contents here...');
    fireEvent.change(textarea, { target: { value: 'hello signed void drop' } });

    const signSwitch = screen.getByRole('checkbox', { name: /Sign payload with GPG key/i });
    fireEvent.click(signSwitch);

    const generateBtn = screen.getByRole('button', { name: /Generate & Copy Link/i });
    fireEvent.click(generateBtn);

    await waitFor(() => {
      expect(window.gpg.signDetached).toHaveBeenCalledTimes(1);
      expect(window.clipboard.writeText).toHaveBeenCalledWith(
        expect.stringContaining('https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.')
      );
    });

    expect(await screen.findByText('Note')).toBeInTheDocument();
    expect(screen.getByText('Signed')).toBeInTheDocument();
  });

  it('opens Diagnostics & Recovery dialog, runs self-test, and shows Firebase rules', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ping: 1 }));
    vi.stubGlobal('fetch', fetchMock);

    render(<VoidDrop config={baseConfig} />);

    const diagBtn = screen.getByRole('button', { name: /Diagnostics & Recovery/i });
    fireEvent.click(diagBtn);

    expect(await screen.findByText('Void Drop Diagnostics & Recovery')).toBeInTheDocument();
    expect(screen.getByText('Anonymous Auth Rules')).toBeInTheDocument();
    expect(screen.getByText('Open Capability Rules')).toBeInTheDocument();

    const selfTestBtn = screen.getByRole('button', { name: /Run Full Self-Test/i });
    fireEvent.click(selfTestBtn);

    expect(await screen.findByText(/Local GPG CLI — Available/i)).toBeInTheDocument();
    expect(await screen.findByText(/Signaling \(Open Capability Rules\) — OK/i)).toBeInTheDocument();
  });
});
