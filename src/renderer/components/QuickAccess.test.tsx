import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import QuickAccess from './QuickAccess';
import { recordKnownTotpPath } from '../utils/totpPathCache';

describe('QuickAccess Component', () => {
  const mockConfig = {
    version: '1.0.0',
    application: {
      start_at_login: false,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 45,
      global_hotkey: 'Ctrl+Shift+P',
      show_dashboard_on_startup: true,
    },
    gopass_core: {
      executable_path: 'gopass',
      auto_sync_on_write: true,
      default_store: 'root',
    },
    theme: { mode: 'system', seasonal_effects: 'off' }
  } as any;

  beforeEach(() => {
    vi.clearAllMocks();

    const store: Record<string, string> = {};
    Object.defineProperty(window, 'localStorage', {
      configurable: true,
      writable: true,
      value: {
        getItem: vi.fn((key: string) => store[key] ?? null),
        setItem: vi.fn((key: string, value: string) => {
          store[key] = String(value);
        }),
        removeItem: vi.fn((key: string) => {
          delete store[key];
        }),
        clear: vi.fn(() => {
          for (const k of Object.keys(store)) delete store[k];
        }),
        length: 0,
        key: vi.fn((idx: number) => Object.keys(store)[idx] ?? null),
      },
    });

    window.gopass = {
      listSecrets: vi.fn().mockResolvedValue([
        'personal/banking/chase',
        'personal/entertainment/netflix',
        'work/infra/aws-root',
      ]),
      showSecret: vi.fn().mockResolvedValue({
        password: 'mypassword123',
        metadata: { username: 'myusername' },
        rawBody: '',
      }),
      insertSecret: vi.fn(),
      quickCreateSecret: vi.fn().mockResolvedValue(undefined),
      pwgen: vi.fn().mockResolvedValue('InstantPass1234567890abc'),
      deleteSecret: vi.fn(),
      syncSecrets: vi.fn(),
      onSecretsChanged: vi.fn(() => vi.fn()),
    } as any;

    window.windowControl = {
      hideQuickAccess: vi.fn().mockResolvedValue(undefined),
      openQuickCreate: vi.fn().mockResolvedValue(undefined),
      openDashboard: vi.fn().mockResolvedValue(undefined),
      onShowQuickAccess: vi.fn(() => vi.fn()),
    } as any;

    window.clipboard = undefined as any;
    window.vault = undefined;

    // Mock clipboard writeText
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: vi.fn().mockResolvedValue(undefined),
      },
      writable: true,
    });
  });

  it('renders search input and loads secrets flat list', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    expect(screen.getByPlaceholderText('Search secrets, paths, or commands...')).toBeInTheDocument();
    expect(window.gopass.listSecrets).toHaveBeenCalled();

    // Verify render list of secrets
    expect(screen.getByText('chase')).toBeInTheDocument();
    expect(screen.getByText('netflix')).toBeInTheDocument();
  });

  it('filters list based on fuzzy search input', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
    
    await act(async () => {
      fireEvent.change(input, { target: { value: 'chase' } });
    });

    expect(screen.getByText('chase')).toBeInTheDocument();
    expect(screen.queryByText('netflix')).not.toBeInTheDocument();
  });

  it('calls showSecret and copies password on Enter press', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.gopass.showSecret).toHaveBeenCalledWith('personal/banking/chase');
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('mypassword123');
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('closes quick access window on Escape key press', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Escape', code: 'Escape' });
    });

    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('opens Quick Create on Ctrl+N even when search has 0 results and carries over domain', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.change(input, { target: { value: 'github.com' } });
    });

    await act(async () => {
      fireEvent.keyDown(input, { key: 'n', code: 'KeyN', ctrlKey: true });
    });

    expect(window.windowControl.openQuickCreate).toHaveBeenCalledWith({
      type: 'website',
      domain: 'github.com',
    });
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('opens Quick Create on Ctrl+Shift+N', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'N', code: 'KeyN', ctrlKey: true, shiftKey: true });
    });

    expect(window.windowControl.openQuickCreate).toHaveBeenCalledWith({ type: 'website' });
  });

  it('shows command row for /new and opens Quick Create on Enter', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.change(input, { target: { value: '/new' } });
    });

    expect(screen.getByText('Quick Create Secret')).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.windowControl.openQuickCreate).toHaveBeenCalledWith({
      type: 'website',
      domain: '',
      username: '',
    });
  });

  it('performs Instant Create on /new domain user and copies password', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.change(input, { target: { value: '/new github.com alice@example.com' } });
    });

    expect(screen.getByText('Instant Create github.com / alice@example.com')).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.gopass.pwgen).toHaveBeenCalledWith('-1 24 1');
    expect(window.gopass.quickCreateSecret).toHaveBeenCalledWith(
      'websites/github.com/alice@example.com',
      'InstantPass1234567890abc',
      { username: 'alice@example.com', url: 'https://github.com' },
      ''
    );
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('InstantPass1234567890abc');
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('guards against overwriting existing secret during /new instant create', async () => {
    vi.mocked(window.gopass.listSecrets).mockResolvedValueOnce([
      'websites/github.com/alice@example.com',
    ]);

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.change(input, { target: { value: '/new github.com alice@example.com' } });
    });

    expect(screen.getByText(/Already exists/i)).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.gopass.quickCreateSecret).not.toHaveBeenCalled();
    expect(window.windowControl.openQuickCreate).toHaveBeenCalledWith({
      type: 'website',
      domain: 'github.com',
      username: 'alice@example.com',
    });
  });

  it('passes explicit edit action when pressing Alt+E', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'e', code: 'KeyE', altKey: true });
    });

    expect(window.windowControl.openDashboard).toHaveBeenCalledWith({
      action: 'edit',
      path: 'personal/banking/chase',
    });
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('prefers window.vault.copyField so passwords and TOTPs bypass renderer memory', async () => {
    window.vault = {
      copyField: vi.fn().mockResolvedValue({ ok: true, copied: true }),
    };

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.vault.copyField).toHaveBeenCalledWith('personal/banking/chase', 'password');
    expect(window.gopass.showSecret).not.toHaveBeenCalled();
    expect(navigator.clipboard.writeText).not.toHaveBeenCalled();
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'o', code: 'KeyO', altKey: true });
    });

    expect(window.vault.copyField).toHaveBeenCalledWith('personal/banking/chase', 'totp');
  });

  it('keeps QuickAccess open and shows inline error when Alt+O copyField returns copied=false', async () => {
    window.vault = {
      copyField: vi.fn().mockResolvedValue({ ok: true, copied: false }),
    };

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'o', code: 'KeyO', altKey: true });
    });

    expect(window.vault.copyField).toHaveBeenCalledWith('personal/banking/chase', 'totp');
    expect(window.windowControl.hideQuickAccess).not.toHaveBeenCalled();
    expect(await screen.findByText(/No TOTP configured/i)).toBeInTheDocument();
  });

  it('falls back to window.clipboard.writeText with secret flag when window.vault is absent', async () => {
    window.clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    };

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.clipboard.writeText).toHaveBeenCalledWith('mypassword123', true);
    expect(navigator.clipboard.writeText).not.toHaveBeenCalled();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'u', code: 'KeyU', altKey: true });
    });

    expect(window.clipboard.writeText).toHaveBeenCalledWith('myusername', false);
  });

  it('clears query, filtered list, error, and selection on security purge event', async () => {
    let purgeCallback: (() => void) | null = null;
    window.windowControl.onPurgeVolatileState = vi.fn((cb: () => void) => {
      purgeCallback = cb;
      return vi.fn();
    });

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...') as HTMLInputElement;
    await act(async () => {
      fireEvent.change(input, { target: { value: 'chase' } });
    });
    expect(input.value).toBe('chase');
    expect(screen.getByText('chase')).toBeInTheDocument();

    expect(purgeCallback).toBeDefined();
    await act(async () => {
      purgeCallback!();
    });

    expect(input.value).toBe('');
    expect(screen.queryByText('chase')).not.toBeInTheDocument();
  });

  it('copies TOTP when clicking the row action button without copying password', async () => {
    window.vault = {
      copyField: vi.fn().mockResolvedValue({ ok: true, copied: true }),
    };

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const copyTotpBtn = screen.getByRole('button', { name: 'Copy TOTP for chase' });
    await act(async () => {
      fireEvent.click(copyTotpBtn);
    });

    expect(window.vault.copyField).toHaveBeenCalledWith('personal/banking/chase', 'totp');
    expect(window.vault.copyField).not.toHaveBeenCalledWith('personal/banking/chase', 'password');
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('shows 2FA badge on unselected known TOTP rows and hides actions on confirmed absent rows', async () => {
    vi.mocked(window.gopass.listSecrets).mockResolvedValueOnce([
      'personal/banking/chase',
      'totp/github',
      'personal/entertainment/netflix',
    ]);
    recordKnownTotpPath('personal/banking/chase', false);

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    // Selected row is chase (confirmed absent) -> row action buttons hidden
    expect(screen.queryByRole('button', { name: 'Copy TOTP for chase' })).not.toBeInTheDocument();
    // Unselected heuristic row totp/github shows quiet 2FA badge
    expect(screen.getByText('2FA', { selector: '.MuiChip-label' })).toBeInTheDocument();
  });

  it('toggles inline live TOTP preview on Alt+T, rolls over code, copies live code, and clears on purge', async () => {
    vi.useFakeTimers();
    try {
      let purgeCallback: (() => void) | null = null;
      window.windowControl.onPurgeVolatileState = vi.fn((cb: () => void) => {
        purgeCallback = cb;
        return vi.fn();
      });
      window.clipboard = {
        writeText: vi.fn().mockResolvedValue(undefined),
      };
      window.totp = {
        previewCodeForSecret: vi.fn().mockResolvedValue({
          hasTotp: true,
          code: '482913',
          formattedCode: '482 913',
          nextCode: '731046',
          nextFormattedCode: '731 046',
          remainingSeconds: 2,
          period: 30,
          encoder: 'default',
        }),
      } as any;

      await act(async () => {
        render(<QuickAccess config={mockConfig} />);
      });

      const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
      await act(async () => {
        fireEvent.keyDown(input, { key: 't', code: 'KeyT', altKey: true });
      });

      expect(window.totp.previewCodeForSecret).toHaveBeenCalledWith('personal/banking/chase');
      expect(screen.getByText('482 913')).toBeInTheDocument();
      expect(window.windowControl.hideQuickAccess).not.toHaveBeenCalled();

      // Advance 2 seconds -> rolls over to next code
      await act(async () => {
        vi.advanceTimersByTime(2000);
      });
      expect(screen.getByText('731 046')).toBeInTheDocument();

      // Purge clears preview immediately
      await act(async () => {
        purgeCallback!();
      });
      expect(screen.queryByLabelText('Live TOTP preview')).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it('copies live preview code with secret flag and closes on Copy button click', async () => {
    window.clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    };
    window.totp = {
      previewCodeForSecret: vi.fn().mockResolvedValue({
        hasTotp: true,
        code: '482913',
        formattedCode: '482 913',
        nextCode: '731046',
        nextFormattedCode: '731 046',
        remainingSeconds: 18,
        period: 30,
        encoder: 'default',
      }),
    } as any;

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const previewBtn = screen.getByRole('button', { name: 'Preview TOTP for chase' });
    await act(async () => {
      fireEvent.click(previewBtn);
    });

    expect(screen.getByText('482 913')).toBeInTheDocument();
    const copyPreviewBtn = screen.getByRole('button', { name: 'Copy' });
    await act(async () => {
      fireEvent.click(copyPreviewBtn);
    });

    expect(window.clipboard.writeText).toHaveBeenCalledWith('482913', true);
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('enters 2FA Mode on /totp and /otp, prioritizes known TOTP entries, and copies TOTP on Enter', async () => {
    vi.mocked(window.gopass.listSecrets).mockResolvedValueOnce([
      'personal/entertainment/netflix',
      'websites/github.com/me',
      'totp/github',
    ]);
    window.vault = {
      copyField: vi.fn().mockResolvedValue({ ok: true, copied: true }),
    };

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
    await act(async () => {
      fireEvent.change(input, { target: { value: '/totp' } });
    });

    expect(screen.getByText('2FA Mode')).toBeInTheDocument();
    expect(screen.getByText('github')).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.vault.copyField).toHaveBeenCalledWith('totp/github', 'totp');
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();

    // Verify /otp alias works too
    await act(async () => {
      fireEvent.change(input, { target: { value: '/otp git' } });
    });
    expect(screen.getByText('2FA Mode')).toBeInTheDocument();
    expect(screen.getByText('github')).toBeInTheDocument();
  });

  it('expands in place into IngestDraftCard on unstructured paste and approves/cancels via window.ai', async () => {
    const ingestParse = vi.fn().mockResolvedValue({
      sessionId: 'sess-123',
      source: 'heuristic',
      draft: {
        path: 'api/stripe',
        type: 'api_credential',
        tags: ['env', 'stripe'],
        metadata: { STRIPE_SECRET_KEY: 'sk_test_1234567890' },
        body: 'STRIPE_SECRET_KEY=sk_test_1234567890',
        confidence: 0.85,
        warnings: [],
      },
    });
    const ingestApprove = vi.fn().mockResolvedValue({
      saved: true,
      path: 'api/stripe',
      entryId: 'api/stripe',
      warnings: [],
      source: 'heuristic',
    });
    const ingestCancel = vi.fn().mockResolvedValue(true);

    window.ai = {
      ingestParse,
      ingestApprove,
      ingestCancel,
    } as any;

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    // Normal single-line paste should NOT trigger ingestion
    await act(async () => {
      fireEvent.paste(input, {
        clipboardData: { getData: () => 'chase' },
      });
    });
    expect(ingestParse).not.toHaveBeenCalled();

    // Multi-line .env paste triggers ingestion in place
    await act(async () => {
      fireEvent.paste(input, {
        clipboardData: {
          getData: () => 'STRIPE_SECRET_KEY=sk_test_1234567890\nSTRIPE_ENV=prod',
        },
      });
    });

    expect(ingestParse).toHaveBeenCalledWith(
      'STRIPE_SECRET_KEY=sk_test_1234567890\nSTRIPE_ENV=prod',
      expect.any(Array),
      undefined
    );
    expect(screen.getByText('Review Ingested Draft')).toBeInTheDocument();
    expect(screen.getByText('Local Heuristic')).toBeInTheDocument();

    // Approve & Save
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Approve & Save/i }));
    });
    expect(ingestApprove).toHaveBeenCalledWith(
      'sess-123',
      expect.objectContaining({ path: 'api/stripe', type: 'api_credential' }),
      undefined
    );
    expect(screen.queryByText('Review Ingested Draft')).not.toBeInTheDocument();

    // Trigger again and Cancel
    await act(async () => {
      fireEvent.paste(input, {
        clipboardData: {
          getData: () => 'STRIPE_SECRET_KEY=sk_test_1234567890\nSTRIPE_ENV=staging',
        },
      });
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    });
    expect(ingestCancel).toHaveBeenCalledWith('sess-123');
  });
});
