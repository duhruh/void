import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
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
    };
    (window as any).fileTokens = {
      selectFile: vi.fn().mockResolvedValue(null),
      readBase64: vi.fn().mockResolvedValue(btoa('token-file-bytes')),
      release: vi.fn().mockResolvedValue(undefined),
    };
    (window as any).windowControl = {
      onSystemResume: vi.fn().mockReturnValue(vi.fn()),
    };
    (window as any).voidDrop = {
      list: vi.fn().mockResolvedValue([]),
      upsert: vi.fn().mockImplementation(async (record) => record),
      update: vi.fn().mockResolvedValue(null),
      consume: vi.fn().mockResolvedValue(null),
      remove: vi.fn().mockResolvedValue(true),
      clear: vi.fn().mockResolvedValue(0),
      getFileBytesBase64: vi.fn().mockResolvedValue(null),
      encryptForRecipient: vi.fn().mockResolvedValue({
        mode: 'age',
        ciphertextBase64: btoa('mock-age-ciphertext'),
        isPostQuantum: false,
        extension: '.age',
      }),
      signOpenPgp: vi.fn().mockResolvedValue({
        algorithm: 'openpgp',
        signature: '-----BEGIN PGP SIGNATURE-----\nTEST\n-----END PGP SIGNATURE-----',
        armored: true,
        createdAt: 1700000000000,
      }),
      onChanged: vi.fn().mockReturnValue(vi.fn()),
    };
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('shows signaling auth error banner with Retry action and hides Diagnostics & Recovery when Developer Mode is disabled', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(401, { error: 'Permission denied' }));
    vi.stubGlobal('fetch', fetchMock);

    render(<VoidDrop config={baseConfig} />);

    expect(await screen.findByText('Signaling Auth Error (401)')).toBeInTheDocument();
    expect(screen.getByText(/Signaling database rejected request \(HTTP 401\)/i)).toBeInTheDocument();
    expect(screen.getByText('Unable to reach the signaling service. Try again shortly.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Diagnostics & Recovery/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Fix$/i })).not.toBeInTheDocument();
    expect(screen.queryByText(/Open Diagnostics & Recovery/i)).not.toBeInTheDocument();

    const initialCalls = fetchMock.mock.calls.length;
    const retryBtn = screen.getByRole('button', { name: /^Retry$/i });
    fireEvent.click(retryBtn);

    await waitFor(() => {
      expect(fetchMock.mock.calls.length).toBeGreaterThan(initialCalls);
    });
  });

  it('shows Fix action and developer hint on 401 when Developer Mode is enabled', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(401, { error: 'Permission denied' }));
    vi.stubGlobal('fetch', fetchMock);

    const devConfig: AppConfig = {
      ...baseConfig,
      developer: {
        ...baseConfig.developer,
        enabled: true,
      },
    };

    render(<VoidDrop config={devConfig} />);

    expect(await screen.findByText('Signaling Auth Error (401)')).toBeInTheDocument();
    expect(screen.getByText(/Open Diagnostics & Recovery/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Retry$/i })).not.toBeInTheDocument();

    const fixBtn = screen.getByRole('button', { name: /^Fix$/i });
    fireEvent.click(fixBtn);
    expect(await screen.findByText('Void Drop Diagnostics & Recovery')).toBeInTheDocument();
  });

  it('closes Diagnostics & Recovery dialog and hides button when Developer Mode is disabled', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ping: 1 }));
    vi.stubGlobal('fetch', fetchMock);

    const devConfig: AppConfig = {
      ...baseConfig,
      developer: {
        ...baseConfig.developer,
        enabled: true,
      },
    };

    const { rerender } = render(<VoidDrop config={devConfig} />);

    fireEvent.click(screen.getByRole('button', { name: /Diagnostics & Recovery/i }));
    expect(await screen.findByText('Void Drop Diagnostics & Recovery')).toBeInTheDocument();

    rerender(<VoidDrop config={baseConfig} />);

    await waitFor(() => {
      expect(screen.queryByText('Void Drop Diagnostics & Recovery')).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: /Diagnostics & Recovery/i })).not.toBeInTheDocument();
    });
  });

  it('creates an OpenPGP-signed text drop cleanly via window.voidDrop.signOpenPgp without direct window.gpg calls', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    render(<VoidDrop config={baseConfig} />);

    await screen.findByText(/Signaling Connected/i);

    const textarea = screen.getByPlaceholderText('Paste raw text or note contents here...');
    fireEvent.change(textarea, { target: { value: 'hello signed void drop' } });

    const signSwitch = screen.getByRole('checkbox', { name: /Sign payload with OpenPGP key/i });
    fireEvent.click(signSwitch);

    const generateBtn = screen.getByRole('button', { name: /Generate & Copy Link/i });
    fireEvent.click(generateBtn);

    await waitFor(() => {
      expect(window.voidDrop?.signOpenPgp).toHaveBeenCalledTimes(1);
      expect(window.gpg.signDetached).not.toHaveBeenCalled();
      expect(window.gpg.encrypt).not.toHaveBeenCalled();
      expect(window.clipboard.writeText).toHaveBeenCalledWith(
        expect.stringContaining('https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.')
      );
    });

    expect(await screen.findByText('Note')).toBeInTheDocument();
    expect(screen.getByText('Signed')).toBeInTheDocument();

    // Secret payload must go to RAM-only window.voidDrop.upsert, NEVER to window.config.saveConfig
    expect(window.voidDrop?.upsert).toHaveBeenCalledWith(
      expect.objectContaining({
        envelopeVersion: 3,
        text: 'hello signed void drop',
        aesKeyHex: expect.any(String),
        url: expect.stringContaining('https://duhruh.me/void/drop.html#'),
        signature: expect.stringContaining('PGP SIGNATURE'),
        signatureAlgorithm: 'openpgp',
        senderSignature: expect.objectContaining({ algorithm: 'openpgp' }),
      }),
      undefined
    );

    expect(window.config.saveConfig).toHaveBeenCalled();
    for (const [savedConfig] of vi.mocked(window.config.saveConfig).mock.calls) {
      for (const savedDrop of savedConfig.void_drops || []) {
        expect(savedDrop).not.toHaveProperty('text');
        expect(savedDrop).not.toHaveProperty('aesKeyHex');
        expect(savedDrop).not.toHaveProperty('url');
        expect(savedDrop).not.toHaveProperty('preparedGpgPayload');
        expect(savedDrop).not.toHaveProperty('preparedEncryptedPayload');
        expect(savedDrop).not.toHaveProperty('signature');
        expect(savedDrop).not.toHaveProperty('senderSignature');
        expect(savedDrop).not.toHaveProperty('filePath');
      }
    }
  });

  it('supports age1pq1 post-quantum recipient encryption with PQ badge and zero GPG calls', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);
    const pqRecipient = 'age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq';
    vi.mocked(window.voidDrop!.encryptForRecipient!).mockResolvedValueOnce({
      mode: 'age-pq',
      ciphertextBase64: btoa('mock-pq-ciphertext'),
      isPostQuantum: true,
      extension: '.age',
    });

    render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    // Zero GPG key listing when OpenPGP mode is not selected
    expect(window.gpg.listKeys).not.toHaveBeenCalled();

    const textarea = screen.getByPlaceholderText('Paste raw text or note contents here...');
    fireEvent.change(textarea, { target: { value: 'hello quantum world' } });

    const modeSelect = screen.getByLabelText(/Recipient Encryption/i);
    fireEvent.mouseDown(modeSelect);
    fireEvent.click(await screen.findByRole('option', { name: /age \/ age1pq1/i }));

    const recipientInput = await screen.findByLabelText(/Recipient age Public Key/i);
    fireEvent.change(recipientInput, { target: { value: pqRecipient } });

    expect(await screen.findByText('Post-Quantum (age1pq1...)')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    await waitFor(() => {
      expect(window.voidDrop?.encryptForRecipient).toHaveBeenCalledWith({
        payloadBase64: btoa('hello quantum world'),
        mode: 'age',
        recipient: pqRecipient,
      });
      expect(window.voidDrop?.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          envelopeVersion: 3,
          recipientEncryptionMode: 'age-pq',
          recipientAddress: pqRecipient,
          preparedEncryptedPayload: btoa('mock-pq-ciphertext'),
          gpgEncrypt: false,
        }),
        undefined
      );
    });

    expect(window.gpg.listKeys).not.toHaveBeenCalled();
    expect(window.gpg.encrypt).not.toHaveBeenCalled();
    expect(await screen.findByText('age PQ')).toBeInTheDocument();
  });

  it('routes optional legacy OpenPGP recipient encryption through window.voidDrop.encryptForRecipient', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);
    const armored = '-----BEGIN PGP MESSAGE-----\nLEGACY\n-----END PGP MESSAGE-----';
    vi.mocked(window.voidDrop!.encryptForRecipient!).mockResolvedValueOnce({
      mode: 'openpgp',
      ciphertextBase64: btoa(armored),
      armoredText: armored,
      isPostQuantum: false,
      extension: '.gpg',
    });

    render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    const textarea = screen.getByPlaceholderText('Paste raw text or note contents here...');
    fireEvent.change(textarea, { target: { value: 'hello legacy openpgp' } });

    const modeSelect = screen.getByLabelText(/Recipient Encryption/i);
    fireEvent.mouseDown(modeSelect);
    fireEvent.click(await screen.findByRole('option', { name: /OpenPGP \(Legacy\)/i }));

    await waitFor(() => {
      expect(window.gpg.listKeys).toHaveBeenCalledTimes(1);
    });

    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    await waitFor(() => {
      expect(window.voidDrop?.encryptForRecipient).toHaveBeenCalledWith({
        payloadBase64: btoa('hello legacy openpgp'),
        mode: 'openpgp',
        recipient: '60F4A2597C4CA693',
      });
      expect(window.gpg.encrypt).not.toHaveBeenCalled();
      expect(window.voidDrop?.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          envelopeVersion: 3,
          recipientEncryptionMode: 'openpgp',
          gpgEncrypt: true,
          preparedGpgPayload: armored,
        }),
        undefined
      );
    });
  });

  it('opens Diagnostics & Recovery dialog, runs self-test, and shows Firebase rules', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ping: 1 }));
    vi.stubGlobal('fetch', fetchMock);

    const devConfig: AppConfig = {
      ...baseConfig,
      developer: {
        ...baseConfig.developer,
        enabled: true,
      },
    };

    render(<VoidDrop config={devConfig} />);

    const diagBtn = screen.getByRole('button', { name: /Diagnostics & Recovery/i });
    fireEvent.click(diagBtn);

    expect(await screen.findByText('Void Drop Diagnostics & Recovery')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Open Capability Rules' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: 'Anonymous Auth Rules' })).toHaveAttribute('aria-selected', 'false');

    const selfTestBtn = screen.getByRole('button', { name: /Run Full Self-Test/i });
    fireEvent.click(selfTestBtn);

    expect(await screen.findByText(/Local GPG CLI — Available/i)).toBeInTheDocument();
    expect(await screen.findByText(/Signaling \(Open Capability Rules\) — OK/i)).toBeInTheDocument();
  });

  it('defaults Diagnostics & Recovery rules tab to Anonymous Auth when signaling_api_key is set', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    const authConfig: AppConfig = {
      ...baseConfig,
      developer: {
        ...baseConfig.developer,
        enabled: true,
        signaling_api_key: 'AIzaSyConfiguredKey',
      },
    };

    render(<VoidDrop config={authConfig} />);

    fireEvent.click(screen.getByRole('button', { name: /Diagnostics & Recovery/i }));
    expect(await screen.findByText('Void Drop Diagnostics & Recovery')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Anonymous Auth Rules' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: 'Open Capability Rules' })).toHaveAttribute('aria-selected', 'false');
  });

  it('keeps expired persisted drops visible while deleting them remotely and marking remoteCleaned', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, null));
    vi.stubGlobal('fetch', fetchMock);

    const expiredSessionId = '0123456789abcdef0123456789abcdef';
    const expiredConfig: AppConfig = {
      ...baseConfig,
      void_drops: [
        {
          sessionId: expiredSessionId,
          name: 'Old Expired Note',
          isFile: false,
          size: 12,
          created: Date.now() - 7200000,
          expiresAt: Date.now() - 3600000,
          url: `https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.${expiredSessionId}.${'a'.repeat(64)}`,
          status: 'pending',
          text: 'stale note',
          aesKeyHex: 'a'.repeat(64),
          maxAccess: 1,
          accessCount: 0,
        },
      ],
    };

    render(<VoidDrop config={expiredConfig} />);

    expect(await screen.findByText('Old Expired Note')).toBeInTheDocument();
    expect(screen.getByText('Expired')).toBeInTheDocument();

    await waitFor(() => {
      const deleteCall = fetchMock.mock.calls.find(
        (c) =>
          String(c[0]).includes(`/sessions/${expiredSessionId}.json`) &&
          c[1]?.method === 'DELETE'
      );
      expect(deleteCall).toBeTruthy();
    });

    await waitFor(() => {
      expect(window.config.saveConfig).toHaveBeenCalledWith(
        expect.objectContaining({
          void_drops: expect.arrayContaining([
            expect.objectContaining({
              sessionId: expiredSessionId,
              name: 'Old Expired Note',
              remoteCleaned: true,
            }),
          ]),
        })
      );
    });

    for (const [savedConfig] of vi.mocked(window.config.saveConfig).mock.calls) {
      for (const savedDrop of savedConfig.void_drops || []) {
        expect(savedDrop).not.toHaveProperty('text');
        expect(savedDrop).not.toHaveProperty('aesKeyHex');
        expect(savedDrop).not.toHaveProperty('url');
      }
    }
  });

  it('hydrates active drops from window.voidDrop and clears them when onChanged broadcasts empty', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    let onChangedCb: ((drops: any[]) => void) | null = null;
    const ramDrop = {
      sessionId: 'ram-drop-1234',
      name: 'Vault Shared Secret',
      isFile: false,
      size: 10,
      created: Date.now(),
      expiresAt: Date.now() + 3600000,
      url: 'https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.ram-drop-1234.abc',
      status: 'pending' as const,
      text: 'vault-secret',
      aesKeyHex: 'b'.repeat(64),
      maxAccess: 1,
      accessCount: 0,
    };

    (window as any).voidDrop.list = vi.fn().mockResolvedValue([ramDrop]);
    (window as any).voidDrop.onChanged = vi.fn((cb) => {
      onChangedCb = cb;
      return vi.fn();
    });

    render(<VoidDrop config={baseConfig} />);
    expect(await screen.findByText('Vault Shared Secret')).toBeInTheDocument();

    // Simulate lock-screen purge broadcasting empty list
    act(() => {
      onChangedCb?.([]);
    });
    await waitFor(() => {
      expect(screen.queryByText('Vault Shared Secret')).not.toBeInTheDocument();
    });
  });

  it('creates a file drop using opaque fileTokens and releases the token on delete', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);
    vi.mocked(window.fileTokens.selectFile).mockResolvedValueOnce({
      token: 'tok-abc-123',
      name: 'report.pdf',
      size: 16,
      expiresAt: Date.now() + 3600000,
    });

    render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    fireEvent.click(screen.getByRole('button', { name: /File Stream/i }));
    fireEvent.click(screen.getByText(/Drag and drop file here/i));

    expect(await screen.findByText('report.pdf')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    await waitFor(() => {
      expect(window.fileTokens.readBase64).toHaveBeenCalledWith('tok-abc-123');
      expect(window.voidDrop?.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'report.pdf',
          isFile: true,
          fileToken: 'tok-abc-123',
        }),
        expect.any(String)
      );
      expect(window.config.saveConfig).toHaveBeenCalledWith(
        expect.objectContaining({
          void_drops: expect.arrayContaining([
            expect.objectContaining({
              name: 'report.pdf',
              isFile: true,
            }),
          ]),
        })
      );
    });

    const savedDrop = vi.mocked(window.config.saveConfig).mock.calls[0][0].void_drops![0];
    expect(savedDrop.filePath).toBeUndefined();
    expect(savedDrop.fileToken).toBeUndefined();

    // Close the auto-opened QR handoff dialog before interacting with the Active Drops list
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Close$/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    // Deleting the drop releases its opaque token
    const deleteBtn = screen.getByRole('button', { name: /Delete drop/i });
    fireEvent.click(deleteBtn);

    await waitFor(() => {
      expect(window.fileTokens.release).toHaveBeenCalledWith('tok-abc-123');
    });
  });

  it('releases an unselected file token when clicking Remove File', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);
    vi.mocked(window.fileTokens.selectFile).mockResolvedValueOnce({
      token: 'tok-remove-me',
      name: 'temp.bin',
      size: 42,
      expiresAt: Date.now() + 3600000,
    });

    render(<VoidDrop config={baseConfig} />);
    fireEvent.click(screen.getByRole('button', { name: /File Stream/i }));
    fireEvent.click(screen.getByText(/Drag and drop file here/i));
    expect(await screen.findByText('temp.bin')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Remove File/i }));
    await waitFor(() => {
      expect(window.fileTokens.release).toHaveBeenCalledWith('tok-remove-me');
    });
  });

  it('handles drag-and-drop File purely in memory without fileTokens.readBase64 or filePath', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    fireEvent.click(screen.getByRole('button', { name: /File Stream/i }));
    const dropzone = screen.getByText(/Drag and drop file here/i);

    const droppedFile = new File(['in-memory-content'], 'dragged.txt', { type: 'text/plain' });
    Object.defineProperty(droppedFile, 'path', { value: 'C:\\secret\\dragged.txt' });
    Object.defineProperty(droppedFile, 'arrayBuffer', {
      value: () => Promise.resolve(new TextEncoder().encode('in-memory-content').buffer),
    });

    fireEvent.drop(dropzone, { dataTransfer: { files: [droppedFile] } });
    expect(await screen.findByText('dragged.txt')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    await waitFor(() => {
      expect(window.config.saveConfig).toHaveBeenCalledWith(
        expect.objectContaining({
          void_drops: expect.arrayContaining([
            expect.objectContaining({
              name: 'dragged.txt',
              isFile: true,
            }),
          ]),
        })
      );
    });

    expect(window.fileTokens.readBase64).not.toHaveBeenCalled();
    const savedDrop = vi.mocked(window.config.saveConfig).mock.calls[0][0].void_drops![0];
    expect(savedDrop.filePath).toBeUndefined();
    expect(savedDrop.fileToken).toBeUndefined();
  });

  it('fetches file bytes via getFileBytesBase64 when re-hosting an active file drop after restart', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    const fileDrop = {
      sessionId: 'restarted-file-1',
      name: 'backup.zip',
      isFile: true,
      size: 12,
      created: Date.now(),
      expiresAt: Date.now() + 3600000,
      url: 'https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.restarted-file-1.abc',
      status: 'pending' as const,
      aesKeyHex: 'c'.repeat(64),
      maxAccess: 1,
      accessCount: 0,
    };

    (window as any).voidDrop.list = vi.fn().mockResolvedValue([fileDrop]);
    (window as any).voidDrop.getFileBytesBase64 = vi.fn().mockResolvedValue(btoa('hello-binary'));

    render(<VoidDrop config={baseConfig} />);
    expect(await screen.findByText('backup.zip')).toBeInTheDocument();
    await waitFor(() => {
      expect(window.voidDrop?.getFileBytesBase64).toHaveBeenCalledWith('restarted-file-1');
    });
  });

  it('allows clearing finished & expired drops from the Active Drops header without Developer Mode', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, null));
    vi.stubGlobal('fetch', fetchMock);

    const activeSessionId = '11111111111111111111111111111111';
    const expiredSessionId = '22222222222222222222222222222222';
    const mixedConfig: AppConfig = {
      ...baseConfig,
      void_drops: [
        {
          sessionId: activeSessionId,
          name: 'Active Pending Note',
          isFile: false,
          size: 10,
          created: Date.now() - 1000,
          expiresAt: Date.now() + 3600000,
          url: `https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.${activeSessionId}.${'a'.repeat(64)}`,
          status: 'pending',
          text: 'keep me',
          aesKeyHex: 'a'.repeat(64),
          maxAccess: 1,
          accessCount: 0,
        },
        {
          sessionId: expiredSessionId,
          name: 'Expired Note',
          isFile: false,
          size: 10,
          created: Date.now() - 7200000,
          expiresAt: Date.now() - 3600000,
          url: `https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.${expiredSessionId}.${'b'.repeat(64)}`,
          status: 'failed',
          text: 'clear me',
          aesKeyHex: 'b'.repeat(64),
          maxAccess: 1,
          accessCount: 0,
          remoteCleaned: true,
        },
      ],
    };

    render(<VoidDrop config={mixedConfig} />);

    expect(await screen.findByText('Active Pending Note')).toBeInTheDocument();
    expect(screen.getByText('Expired Note')).toBeInTheDocument();

    const clearBtn = screen.getByRole('button', { name: /Clear finished & expired drops/i });
    fireEvent.click(clearBtn);

    await waitFor(() => {
      expect(screen.queryByText('Expired Note')).not.toBeInTheDocument();
      expect(screen.getByText('Active Pending Note')).toBeInTheDocument();
    });
  });

  it('applies Quick 5-Min Preset and displays SVG QR code and CLI snippet on drop creation', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);
    const onPrefillConsumed = vi.fn();

    render(
      <VoidDrop
        config={baseConfig}
        prefillRequest={{
          id: 1,
          text: 'ephemeral-token',
          name: 'api-token',
          quickPreset: true,
        }}
        onPrefillConsumed={onPrefillConsumed}
      />
    );

    expect(onPrefillConsumed).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('quick-preset-chip')).toHaveTextContent('1-time access');
    expect(screen.getByTestId('quick-preset-chip')).toHaveTextContent('5 min TTL');
    expect(screen.getByDisplayValue('ephemeral-token')).toBeInTheDocument();

    const generateBtn = screen.getByRole('button', { name: /Generate & Copy Link/i });
    fireEvent.click(generateBtn);

    expect(await screen.findByTestId('drop-handoff-panel')).toBeInTheDocument();
    expect(screen.getByTestId('handoff-qr-svg')).toBeInTheDocument();
    expect(screen.getByTestId('handoff-cli-snippet')).toHaveTextContent('max-access: 1');
    expect(screen.getByTestId('handoff-cli-snippet')).not.toHaveTextContent('ephemeral-token');

    // Verify upsert called with 5-minute TTL, maxAccess: 1, and prefill name
    const upsertCall = vi.mocked((window as any).voidDrop.upsert).mock.calls[0][0];
    expect(upsertCall.name).toBe('api-token');
    expect(upsertCall.maxAccess).toBe(1);
    expect(upsertCall.expiresAt - upsertCall.created).toBe(300_000);
  });

  it('activates Quick Preset when clicking Quick 5-Min Preset button', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    render(<VoidDrop config={baseConfig} />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(screen.queryByTestId('quick-preset-chip')).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId('quick-preset-btn'));
    expect(screen.getByTestId('quick-preset-chip')).toHaveTextContent('Quick Preset:');
  });

  it('does not create duplicate Active Drops when upsert broadcasts onChanged before resolving', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    let onChangedCb: ((drops: any[]) => void) | null = null;
    (window as any).voidDrop.onChanged = vi.fn((cb: (drops: any[]) => void) => {
      onChangedCb = cb;
      return vi.fn();
    });
    (window as any).voidDrop.upsert = vi.fn(async (record: any) => {
      // Simulate main-process broadcast firing before the IPC promise resolves
      if (onChangedCb) {
        onChangedCb([record]);
      }
      return record;
    });

    render(
      <VoidDrop
        config={baseConfig}
        prefillRequest={{
          id: 42,
          text: 'one-time-secret',
          name: 'dedupe-test-secret',
          quickPreset: true,
        }}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    expect(await screen.findByTestId('drop-handoff-panel')).toBeInTheDocument();

    // Only one Active Drop item should be rendered
    await waitFor(() => {
      expect(screen.getAllByText('dedupe-test-secret')).toHaveLength(1);
    });

    // Persisted config.void_drops must contain strictly one entry for this sessionId
    const saveCalls = vi.mocked((window as any).config.saveConfig).mock.calls;
    expect(saveCalls.length).toBeGreaterThan(0);
    const lastSavedConfig = saveCalls[saveCalls.length - 1][0];
    const matching = (lastSavedConfig.void_drops || []).filter(
      (d: any) => d.name === 'dedupe-test-secret'
    );
    expect(matching).toHaveLength(1);
  });

  it('ignores rapid double-clicks on Generate & Copy Link while a drop is in flight', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    let resolveUpsert: ((val: any) => void) | null = null;
    (window as any).voidDrop.upsert = vi.fn(
      (record: any) =>
        new Promise((resolve) => {
          resolveUpsert = () => resolve(record);
        })
    );

    render(
      <VoidDrop
        config={baseConfig}
        prefillRequest={{
          id: 99,
          text: 'double-click-secret',
          name: 'double-click-test',
          quickPreset: true,
        }}
      />
    );

    const generateBtn = screen.getByRole('button', { name: /Generate & Copy Link/i });
    fireEvent.click(generateBtn);
    fireEvent.click(generateBtn);

    await waitFor(() => {
      expect((window as any).voidDrop.upsert).toHaveBeenCalledTimes(1);
    });

    await act(async () => {
      resolveUpsert?.(undefined);
    });

    expect(await screen.findByTestId('drop-handoff-panel')).toBeInTheDocument();
    expect((window as any).voidDrop.upsert).toHaveBeenCalledTimes(1);
  });

  it('opens, closes, and reopens the QR handoff popup dialog when clicking QR on an active drop', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    const now = Date.now();
    const dropUrl = `https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.${'a'.repeat(32)}.${'b'.repeat(64)}`;
    const activeConfig: AppConfig = {
      ...baseConfig,
      void_drops: [
        {
          sessionId: 'a'.repeat(32),
          name: 'active-qr-note',
          isFile: false,
          size: 12,
          created: now - 5_000,
          expiresAt: now + 3_600_000,
          url: dropUrl,
          status: 'pending',
          aesKeyHex: 'b'.repeat(64),
          maxAccess: 1,
          accessCount: 0,
        },
      ],
    };

    render(<VoidDrop config={activeConfig} />);

    expect(await screen.findByText('active-qr-note')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /^QR$/i }));

    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(screen.getByTestId('drop-handoff-panel')).toBeInTheDocument();
    expect(screen.getByTestId('handoff-qr-svg')).toBeInTheDocument();
    expect(screen.getByLabelText(/One-Time Drop URL/i)).toHaveValue(dropUrl);

    fireEvent.click(screen.getByRole('button', { name: /^Close$/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /^QR$/i }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(screen.getByTestId('handoff-qr-svg')).toBeInTheDocument();
  });

  it('does not render a QR button on failed unexpired drops', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    const now = Date.now();
    const failedConfig: AppConfig = {
      ...baseConfig,
      void_drops: [
        {
          sessionId: 'c'.repeat(32),
          name: 'failed-qr-note',
          isFile: false,
          size: 12,
          created: now - 5_000,
          expiresAt: now + 3_600_000,
          url: `https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.${'c'.repeat(32)}.${'d'.repeat(64)}`,
          status: 'failed',
          lastError: 'Connection lost.',
          aesKeyHex: 'd'.repeat(64),
          maxAccess: 1,
          accessCount: 0,
        },
      ],
    };

    render(<VoidDrop config={failedConfig} />);

    expect(await screen.findByText('failed-qr-note')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^QR$/i })).not.toBeInTheDocument();
  });

  it('shows a fallback warning inside the QR dialog when the URL exceeds QR encoder capacity', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    const now = Date.now();
    const oversizedUrl = `https://duhruh.me/void/drop.html#very-long-signaling-host.example.com.${'e'.repeat(32)}.${'f'.repeat(64)}&k=${'x'.repeat(500)}`;
    const oversizedConfig: AppConfig = {
      ...baseConfig,
      void_drops: [
        {
          sessionId: 'e'.repeat(32),
          name: 'oversized-qr-note',
          isFile: false,
          size: 12,
          created: now - 5_000,
          expiresAt: now + 3_600_000,
          url: oversizedUrl,
          status: 'pending',
          aesKeyHex: 'f'.repeat(64),
          maxAccess: 1,
          accessCount: 0,
        },
      ],
    };

    render(<VoidDrop config={oversizedConfig} />);

    expect(await screen.findByText('oversized-qr-note')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^QR$/i }));

    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(screen.getByTestId('handoff-qr-unavailable')).toBeInTheDocument();
    expect(screen.queryByTestId('handoff-qr-svg')).not.toBeInTheDocument();
    expect(screen.getByLabelText(/One-Time Drop URL/i)).toHaveValue(oversizedUrl);
  });

  it('infers mimeType from decrypted file bytes when creating a file drop with empty file.type', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    const { container } = render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    fireEvent.click(screen.getByRole('button', { name: /File Stream/i }));

    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
    const file = new File([pngBytes], 'extensionless-image', { type: '' });
    if (typeof file.arrayBuffer !== 'function') {
      Object.defineProperty(file, 'arrayBuffer', {
        value: vi.fn().mockResolvedValue(pngBytes.buffer),
      });
    }

    const input = container.querySelector('input[type="file"]') as HTMLInputElement;
    expect(input).toBeTruthy();
    fireEvent.change(input, { target: { files: [file] } });

    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    await waitFor(() => {
      expect(window.voidDrop?.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'extensionless-image',
          isFile: true,
          mimeType: 'image/png',
        }),
        expect.any(String)
      );
      expect(window.config.saveConfig).toHaveBeenCalledWith(
        expect.objectContaining({
          void_drops: expect.arrayContaining([
            expect.objectContaining({
              name: 'extensionless-image',
              isFile: true,
              mimeType: 'image/png',
            }),
          ]),
        })
      );
    });
  });

  it('shows standing-wave scanning indicator and amber-coral review panel when pre-flight scan detects secrets', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    let resolveScan: ((val: any) => void) | null = null;
    const rawSecret = 'ghp_1234567890abcdefghijklmnopqrstuv';
    (window as any).voidDrop.preflightScan = vi.fn(
      () =>
        new Promise((resolve) => {
          resolveScan = resolve;
        })
    );
    (window as any).voidDrop.preflightApplyRedaction = vi.fn();
    (window as any).voidDrop.preflightClear = vi.fn().mockResolvedValue(true);

    render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    const textarea = screen.getByPlaceholderText('Paste raw text or note contents here...');
    fireEvent.change(textarea, { target: { value: `Token: ${rawSecret}` } });
    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    expect(await screen.findByTestId('preflight-scanning-indicator')).toBeInTheDocument();
    expect(window.voidDrop?.upsert).not.toHaveBeenCalled();

    await act(async () => {
      resolveScan?.({
        scanId: 'scan-1',
        hasFindings: true,
        canRedactInPlace: true,
        scannedBytes: 42,
        findings: [
          {
            id: 'finding-1',
            type: 'vault_secret',
            handle: 'void://work/github',
            source: 'vault-fingerprint',
            confidence: 1,
            maskedPreview: '{{VOID_REDACTED}}',
          },
          {
            id: 'finding-2',
            type: 'github_token',
            source: 'deterministic',
            confidence: 0.98,
            maskedPreview: 'ghp_••••••',
          },
        ],
      });
    });

    const panel = await screen.findByTestId('preflight-review-panel');
    expect(panel).toHaveAttribute('data-ambient-state', 'firewall-alert');
    expect(panel).toHaveTextContent('Vault Secret');
    expect(panel).toHaveTextContent('void://work/github');
    expect(panel).toHaveTextContent('GitHub Token');
    expect(panel).toHaveTextContent('ghp_••••••');
    expect(panel).toHaveTextContent('{{VOID_REDACTED}}');
    expect(panel.textContent).not.toContain(rawSecret);
    expect(window.voidDrop?.upsert).not.toHaveBeenCalled();
  });

  it('applies redacted RAM-only copy on Redact Before Sending without modifying the source vault', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    const rawSecret = 'ghp_1234567890abcdefghijklmnopqrstuv';
    (window as any).voidDrop.preflightScan = vi.fn().mockResolvedValue({
      scanId: 'scan-redact-1',
      hasFindings: true,
      canRedactInPlace: true,
      scannedBytes: 42,
      findings: [
        {
          id: 'finding-1',
          type: 'github_token',
          source: 'deterministic',
          confidence: 0.98,
          maskedPreview: 'ghp_••••••',
        },
      ],
    });
    (window as any).voidDrop.preflightApplyRedaction = vi.fn().mockResolvedValue({
      text: 'Token: {{VOID_REDACTED_1}}',
      redactedCount: 1,
    });
    (window as any).voidDrop.preflightClear = vi.fn().mockResolvedValue(true);

    render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    const textarea = screen.getByPlaceholderText('Paste raw text or note contents here...');
    fireEvent.change(textarea, { target: { value: `Token: ${rawSecret}` } });
    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    expect(await screen.findByTestId('preflight-review-panel')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Redact Before Sending/i }));

    await waitFor(() => {
      expect(window.voidDrop?.preflightApplyRedaction).toHaveBeenCalledWith('scan-redact-1');
      expect(window.voidDrop?.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          text: 'Token: {{VOID_REDACTED_1}}',
        }),
        undefined
      );
    });
    const upsertRecord = vi.mocked(window.voidDrop!.upsert).mock.calls[0][0];
    expect(upsertRecord.text).not.toContain(rawSecret);
  });

  it('clears scan buffer and sends original payload on Send Anyway', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    const rawSecret = 'ghp_override1234567890abcdefghijklmn';
    (window as any).voidDrop.preflightScan = vi.fn().mockResolvedValue({
      scanId: 'scan-override-1',
      hasFindings: true,
      canRedactInPlace: true,
      scannedBytes: 42,
      findings: [
        {
          id: 'finding-1',
          type: 'github_token',
          source: 'deterministic',
          confidence: 0.98,
          maskedPreview: 'ghp_••••••',
        },
      ],
    });
    (window as any).voidDrop.preflightClear = vi.fn().mockResolvedValue(true);

    render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    const textarea = screen.getByPlaceholderText('Paste raw text or note contents here...');
    fireEvent.change(textarea, { target: { value: rawSecret } });
    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    expect(await screen.findByTestId('preflight-review-panel')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Send Anyway/i }));

    await waitFor(() => {
      expect(window.voidDrop?.preflightClear).toHaveBeenCalledWith('scan-override-1');
      expect(window.voidDrop?.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          text: rawSecret,
        }),
        undefined
      );
    });
  });

  it('clears scan buffer and aborts transfer on Cancel', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    (window as any).voidDrop.preflightScan = vi.fn().mockResolvedValue({
      scanId: 'scan-cancel-1',
      hasFindings: true,
      canRedactInPlace: true,
      scannedBytes: 42,
      findings: [
        {
          id: 'finding-1',
          type: 'us_ssn',
          source: 'deterministic',
          confidence: 0.88,
          maskedPreview: '•••-••-••••',
        },
      ],
    });
    (window as any).voidDrop.preflightClear = vi.fn().mockResolvedValue(true);

    render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    const textarea = screen.getByPlaceholderText('Paste raw text or note contents here...');
    fireEvent.change(textarea, { target: { value: '123-45-6789' } });
    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    expect(await screen.findByTestId('preflight-review-panel')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Cancel$/i }));

    await waitFor(() => {
      expect(window.voidDrop?.preflightClear).toHaveBeenCalledWith('scan-cancel-1');
      expect(screen.queryByTestId('preflight-review-panel')).not.toBeInTheDocument();
    });
    expect(window.voidDrop?.upsert).not.toHaveBeenCalled();
  });

  it('passes through cleanly when pre-flight scan detects zero findings', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    (window as any).voidDrop.preflightScan = vi.fn().mockResolvedValue({
      scanId: 'scan-clean-1',
      hasFindings: false,
      canRedactInPlace: true,
      scannedBytes: 11,
      findings: [],
    });

    render(<VoidDrop config={baseConfig} />);
    await screen.findByText(/Signaling Connected/i);

    const textarea = screen.getByPlaceholderText('Paste raw text or note contents here...');
    fireEvent.change(textarea, { target: { value: 'clean hello' } });
    fireEvent.click(screen.getByRole('button', { name: /Generate & Copy Link/i }));

    await waitFor(() => {
      expect(window.voidDrop?.preflightScan).toHaveBeenCalledWith({ text: 'clean hello' });
      expect(window.voidDrop?.upsert).toHaveBeenCalledWith(
        expect.objectContaining({ text: 'clean hello' }),
        undefined
      );
    });
    expect(screen.queryByTestId('preflight-review-panel')).not.toBeInTheDocument();
  });
});
