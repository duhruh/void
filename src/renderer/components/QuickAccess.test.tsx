import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import Fuse from 'fuse.js';
import QuickAccess from './QuickAccess';
import { recordKnownTotpPath } from '../utils/totpPathCache';
import { boostPathsByLocalContext } from '../../main/core/ai/intentCommandParser';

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

  it('keeps deterministic fuzzy search <50ms over 1,200 paths with AI disabled, loading, and enabled', async () => {
    vi.useFakeTimers();
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const largePaths = Array.from({ length: 1200 }, (_, i) => {
        const team = i % 3 === 0 ? 'work' : i % 3 === 1 ? 'personal' : 'infra';
        return `${team}/service-${i}/env-${i % 7}/secret-${i}`;
      });
      largePaths.push('infra/austin/staging/postgres-primary');

      // Direct search benchmark over 1,200 paths (Fuse.js + context boosting)
      const fuse = new Fuse(largePaths, { threshold: 0.4, distance: 100 });
      // Warm up V8 JIT so cold parallel CI workers measure steady-state search latency.
      fuse.search('postgres-primary');
      const benchStart = performance.now();
      const benchMatches = fuse.search('postgres-primary').map((r) => r.item);
      const benchBoosted = boostPathsByLocalContext(benchMatches, null).orderedPaths;
      const benchElapsed = performance.now() - benchStart;
      expect(benchElapsed).toBeLessThan(50);
      expect(benchBoosted).toContain('infra/austin/staging/postgres-primary');

      const broadStart = performance.now();
      const broadMatches = fuse.search('service-42').map((r) => r.item);
      expect(performance.now() - broadStart).toBeLessThan(50);
      expect(broadMatches.length).toBeGreaterThan(0);

      window.gopass.listSecrets = vi.fn().mockResolvedValue(largePaths);

      // 1. AI disabled
      window.ai = undefined;
      window.firewall = undefined;
      let disabledRender!: ReturnType<typeof render>;
      await act(async () => {
        disabledRender = render(<QuickAccess config={mockConfig} />);
      });

      const inputDisabled = screen.getByPlaceholderText('Search secrets, paths, or commands...');
      await act(async () => {
        fireEvent.change(inputDisabled, { target: { value: 'postgres-primary' } });
      });
      expect(screen.getByText('postgres-primary')).toBeInTheDocument();
      disabledRender.unmount();

      // 2. AI loading (unresolved promise)
      let resolveSemantic!: (hits: Array<{ entryId: string; score: number }>) => void;
      window.ai = {
        semanticSearch: vi.fn().mockImplementation(
          () =>
            new Promise((resolve) => {
              resolveSemantic = resolve;
            })
        ),
      } as any;

      let loadingRender!: ReturnType<typeof render>;
      await act(async () => {
        loadingRender = render(<QuickAccess config={mockConfig} />);
      });

      const inputLoading = screen.getByPlaceholderText('Search secrets, paths, or commands...');
      await act(async () => {
        fireEvent.change(inputLoading, { target: { value: 'postgres-primary' } });
      });
      expect(screen.getByText('postgres-primary')).toBeInTheDocument();

      // Trigger debounced semantic call -> loading indicator appears
      await act(async () => {
        vi.advanceTimersByTime(150);
      });
      expect(screen.getByTestId('semantic-search-indicator')).toBeInTheDocument();

      // 3. AI enabled (resolves cleanly)
      await act(async () => {
        resolveSemantic([{ entryId: 'infra/texas-backup-db', score: 0.91 }]);
      });
      expect(screen.getByText('texas-backup-db')).toBeInTheDocument();
      await act(async () => {
        fireEvent.change(inputLoading, { target: { value: 'service-42' } });
      });
      loadingRender.unmount();

      // Verify QuickAccess never crossed its internal 50ms search latency budget in any AI state
      const latencyWarnings = warnSpy.mock.calls.filter(([msg]) =>
        String(msg).includes('Fuzzy search latency exceeded 50ms')
      );
      expect(latencyWarnings).toHaveLength(0);
    } finally {
      warnSpy.mockRestore();
      vi.useRealTimers();
    }
  });

  it('layers semantic matches beneath deterministic results with Semantic pill and aurora-tide indicator', async () => {
    vi.useFakeTimers();
    try {
      let resolveSemantic!: (hits: Array<{ entryId: string; score: number }>) => void;
      window.ai = {
        semanticSearch: vi.fn().mockImplementation(
          () =>
            new Promise((resolve) => {
              resolveSemantic = resolve;
            })
        ),
      } as any;

      await act(async () => {
        render(<QuickAccess config={mockConfig} />);
      });

      const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
      await act(async () => {
        fireEvent.change(input, { target: { value: 'banking' } });
      });

      // Deterministic match appears immediately
      expect(screen.getByText('chase')).toBeInTheDocument();

      await act(async () => {
        vi.advanceTimersByTime(150);
      });
      expect(window.ai!.semanticSearch).toHaveBeenCalledWith('banking', 8, undefined);
      expect(screen.getByTestId('semantic-search-indicator')).toBeInTheDocument();

      await act(async () => {
        resolveSemantic([
          { entryId: 'personal/banking/chase', score: 0.98 }, // duplicate -> deduped
          { entryId: 'personal/finance/fidelity-roth', score: 0.84 },
        ]);
      });

      expect(screen.queryByTestId('semantic-search-indicator')).not.toBeInTheDocument();
      expect(screen.getByText('Semantic Matches')).toBeInTheDocument();
      expect(screen.getAllByTestId('semantic-result-row')).toHaveLength(1);
      expect(screen.getByText('fidelity-roth')).toBeInTheDocument();
      expect(screen.getByText('Semantic', { selector: '.MuiChip-label' })).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it('fetches local context on open, boosts matching entries with Context pill, and clears on purge', async () => {
    let purgeCallback: (() => void) | null = null;
    window.windowControl.onPurgeVolatileState = vi.fn((cb: () => void) => {
      purgeCallback = cb;
      return vi.fn();
    });
    window.firewall = {
      getContext: vi.fn().mockResolvedValue({
        app: { appName: 'Code', source: 'windows' },
        origin: { origin: 'https://github.com', hostname: 'github.com', reportedAt: Date.now(), source: 'extension' },
        repo: { name: 'void', rootPath: 'C:/dev/void', vcs: 'jj', source: 'window-title' },
        capturedAt: Date.now(),
      }),
    } as any;
    window.gopass.listSecrets = vi.fn().mockResolvedValue([
      'personal/entertainment/netflix',
      'websites/github.com/alice',
      'work/void/signing-key',
    ]);

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    expect(window.firewall!.getContext).toHaveBeenCalled();
    const contextPills = screen.getAllByText('Context', { selector: '.MuiChip-label' });
    expect(contextPills).toHaveLength(2);

    const listItems = screen.getAllByRole('listitem');
    expect(listItems[0]).toHaveTextContent('alice');
    expect(listItems[1]).toHaveTextContent('signing-key');

    await act(async () => {
      purgeCallback!();
    });
    expect(screen.queryByText('Context', { selector: '.MuiChip-label' })).not.toBeInTheDocument();
  });

  it('renders explicit / intent command confirmation card and opens confirmation UI on Enter without mutating', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
    await act(async () => {
      fireEvent.change(input, { target: { value: '/share work/infra/aws-root for 1h signed' } });
    });

    expect(screen.getByTestId('intent-command-card')).toBeInTheDocument();
    expect(screen.getByText('Share work/infra/aws-root via Void Drop')).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.windowControl.openDashboard).toHaveBeenCalledWith({
      action: 'intent',
      intent: 'share',
      entry: 'work/infra/aws-root',
      duration: '1h',
      durationSeconds: 3600,
      signed: true,
    });
    expect(window.gopass.quickCreateSecret).not.toHaveBeenCalled();
    expect(window.gopass.insertSecret).not.toHaveBeenCalled();
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('renders bare verb phrases as secondary Action row and never hijacks Enter when a secret matches', async () => {
    window.gopass.listSecrets = vi.fn().mockResolvedValue([
      'share aws notes',
      'personal/banking/chase',
    ]);

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
    await act(async () => {
      fireEvent.change(input, { target: { value: 'share aws' } });
    });

    // Deterministic matching secret and secondary suggestion row are both shown
    expect(screen.getByText('share aws notes')).toBeInTheDocument();
    expect(screen.getByTestId('intent-suggestion-row')).toBeInTheDocument();
    expect(screen.getByText('Action', { selector: '.MuiChip-label' })).toBeInTheDocument();

    // Enter MUST copy the matching secret, NOT open the intent confirmation UI
    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });
    expect(window.gopass.showSecret).toHaveBeenCalledWith('share aws notes');
    expect(window.windowControl.openDashboard).not.toHaveBeenCalled();

    // Clicking the Action row explicitly opens the confirmation UI
    await act(async () => {
      fireEvent.click(screen.getByTestId('intent-suggestion-row'));
    });
    expect(window.windowControl.openDashboard).toHaveBeenCalledWith({
      action: 'intent',
      intent: 'share',
      entry: 'aws',
      duration: undefined,
      durationSeconds: undefined,
      signed: false,
    });
  });

  it('drops in-flight semantic search results arriving after security purge', async () => {
    vi.useFakeTimers();
    try {
      let purgeCallback: (() => void) | null = null;
      window.windowControl.onPurgeVolatileState = vi.fn((cb: () => void) => {
        purgeCallback = cb;
        return vi.fn();
      });

      let resolveSemantic!: (hits: Array<{ entryId: string; score: number }>) => void;
      window.ai = {
        semanticSearch: vi.fn().mockImplementation(
          () =>
            new Promise((resolve) => {
              resolveSemantic = resolve;
            })
        ),
      } as any;

      await act(async () => {
        render(<QuickAccess config={mockConfig} />);
      });

      const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
      await act(async () => {
        fireEvent.change(input, { target: { value: 'router wifi' } });
      });
      await act(async () => {
        vi.advanceTimersByTime(150);
      });
      expect(screen.getByTestId('semantic-search-indicator')).toBeInTheDocument();

      await act(async () => {
        purgeCallback!();
      });
      expect(screen.queryByTestId('semantic-search-indicator')).not.toBeInTheDocument();

      await act(async () => {
        resolveSemantic([{ entryId: 'home/router/wifi-password', score: 0.92 }]);
      });
      expect(screen.queryByText('wifi-password')).not.toBeInTheDocument();
      expect(screen.queryByText('Semantic Matches')).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it('renders a calm single-line footer with clickable Tab Actions and / Commands', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const footer = screen.getByTestId('quick-access-footer');
    expect(footer).toHaveTextContent(/Copy/);
    expect(footer).toHaveTextContent(/Tab\s*Actions/);
    expect(footer).toHaveTextContent(/\/\s*Commands/);
    expect(footer).toHaveTextContent(/Esc Close/);
    // Old overloaded list is gone
    expect(footer).not.toHaveTextContent('/share /lease /audit /redact /ask');
  });

  it('opens self-explanatory / command palette and fills selected command', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
    await act(async () => {
      fireEvent.change(input, { target: { value: '/' } });
    });

    const palette = screen.getByTestId('quick-access-command-palette');
    expect(palette).toHaveTextContent('Send one-time secret');
    expect(palette).toHaveTextContent('Grant agent access');
    expect(palette).toHaveTextContent('Scrub secrets from text');
    expect(palette).toHaveTextContent('Ask local AI about a note');
    expect(palette).toHaveTextContent('Inspect activity log');

    await act(async () => {
      fireEvent.click(screen.getByTestId('palette-cmd-lease'));
    });

    expect((input as HTMLInputElement).value).toBe('/lease ');
  });

  it('toggles contextual Tab Actions popover and closes only the popover on Escape', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
    await act(async () => {
      fireEvent.keyDown(input, { key: 'Tab' });
    });

    expect(screen.getByTestId('quick-access-actions-menu')).toBeInTheDocument();
    expect(screen.getByTestId('quick-action-share-drop')).toBeInTheDocument();
    expect(screen.getByTestId('quick-action-lease-agent')).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Escape' });
    });

    expect(screen.queryByTestId('quick-access-actions-menu')).not.toBeInTheDocument();
    expect(window.windowControl.hideQuickAccess).not.toHaveBeenCalled();
  });

  it('skips semantic search and keeps ambient state idle when AI is disabled in config', async () => {
    vi.useFakeTimers();
    try {
      const semanticSearchSpy = vi.fn().mockResolvedValue([]);
      window.ai = {
        semanticSearch: semanticSearchSpy,
      } as any;

      const aiDisabledConfig = {
        ...mockConfig,
        ai: {
          enabled: false,
          tier1Provider: 'disabled',
          tier2Provider: 'disabled',
        },
      };

      const { container } = await act(async () => {
        return render(<QuickAccess config={aiDisabledConfig} />);
      });

      const surface = container.querySelector('[data-ambient-state]');
      expect(surface).toHaveAttribute('data-ambient-state', 'idle');

      const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
      await act(async () => {
        fireEvent.change(input, { target: { value: 'ban' } });
      });

      await act(async () => {
        vi.advanceTimersByTime(200);
      });

      expect(semanticSearchSpy).not.toHaveBeenCalled();
      expect(screen.queryByTestId('semantic-search-indicator')).not.toBeInTheDocument();
      expect(surface).toHaveAttribute('data-ambient-state', 'idle');
    } finally {
      vi.useRealTimers();
    }
  });

  it('does not combine animate-fade-in with data-ambient-state across semantic loading transitions', async () => {
    vi.useFakeTimers();
    try {
      let resolveSemantic!: (hits: Array<{ entryId: string; score: number }>) => void;
      window.ai = {
        semanticSearch: vi.fn().mockImplementation(
          () =>
            new Promise((resolve) => {
              resolveSemantic = resolve;
            })
        ),
      } as any;

      const { container } = await act(async () => {
        return render(<QuickAccess config={mockConfig} />);
      });

      const surface = container.querySelector('[data-ambient-state]');
      expect(surface).not.toBeNull();
      expect(surface).toHaveAttribute('data-ambient-state', 'idle');
      expect(surface).not.toHaveClass('animate-fade-in');

      const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
      await act(async () => {
        fireEvent.change(input, { target: { value: 'ban' } });
      });

      await act(async () => {
        vi.advanceTimersByTime(150);
      });

      expect(surface).toHaveAttribute('data-ambient-state', 'ai-active');
      expect(surface).not.toHaveClass('animate-fade-in');

      await act(async () => {
        resolveSemantic([]);
      });

      expect(surface).toHaveAttribute('data-ambient-state', 'idle');
      expect(surface).not.toHaveClass('animate-fade-in');
    } finally {
      vi.useRealTimers();
    }
  });

  it('skips decrypting locked void-native index on hidden boot mount and loads when QuickAccess opens', async () => {
    let onShowCb: (() => void) | null = null;
    const listEntries = vi.fn().mockResolvedValue([
      {
        id: 'u1',
        path: 'personal/github',
        type: 'login',
        tags: [],
        updatedAt: 1,
        brokerable: false,
        vaultId: 'personal',
      },
    ]);
    window.windowControl.onShowQuickAccess = vi.fn((cb: () => void) => {
      onShowCb = cb;
      return () => {};
    });
    window.vault = {
      copyField: vi.fn(),
      listVaults: vi.fn().mockResolvedValue([
        {
          id: 'personal',
          alias: 'personal',
          kind: 'void-native',
          supportsEncryptedIndex: true,
          supportsNativePQ: true,
          isDefault: true,
          indexLocked: true,
        },
      ]),
      listEntries,
    } as any;

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    // Hidden mount must NOT trigger index decryption (no splash-screen PIN prompt)
    expect(listEntries).not.toHaveBeenCalled();

    // Explicitly showing QuickAccess loads the vault entries
    await act(async () => {
      onShowCb?.();
      await Promise.resolve();
    });

    expect(listEntries).toHaveBeenCalledTimes(1);
    expect(listEntries).toHaveBeenCalledWith('personal');
  });
});
