import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import QuickCreatePopup from './QuickCreatePopup';

describe('QuickCreatePopup Component', () => {
  const mockConfig = {
    version: '1.0.0',
    application: {
      start_at_login: false,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 30,
      global_hotkey: 'CommandOrControl+Shift+P',
      show_dashboard_on_startup: true,
    },
    gopass_core: {
      executable_path: 'gopass',
      auto_sync_on_write: false,
      default_store: 'root',
    },
    theme: { mode: 'system', seasonal_effects: 'off' },
  } as any;

  let draftToReturn: any = {};

  beforeEach(() => {
    vi.clearAllMocks();
    draftToReturn = {};

    window.gopass = {
      listSecrets: vi.fn().mockResolvedValue(['websites/existing.com/alice']),
      listMounts: vi.fn().mockResolvedValue([{ alias: 'root', path: '/mock/root', isRoot: true }]),
      pwgen: vi.fn().mockResolvedValue('GeneratedPass1234567890ab'),
      quickCreateSecret: vi.fn().mockResolvedValue(undefined),
    } as any;

    window.windowControl = {
      getQuickCreateDraft: vi.fn().mockImplementation(async () => draftToReturn),
      onShowQuickCreate: vi.fn(() => vi.fn()),
      hideQuickCreate: vi.fn().mockResolvedValue(undefined),
      openDashboard: vi.fn().mockResolvedValue(undefined),
    } as any;

    window.clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    } as any;
  });

  it('renders side-by-side Domain and Username fields without prefix and generates default 24-char password without symbols', async () => {
    await act(async () => {
      render(<QuickCreatePopup config={mockConfig} />);
    });

    expect(screen.getByLabelText('Domain / URL')).toBeInTheDocument();
    expect(screen.getByLabelText('Username')).toBeInTheDocument();
    expect(screen.queryByText(/websites\//i)).not.toBeInTheDocument();
    expect(window.gopass.pwgen).toHaveBeenCalledWith('-1 24 1');

    const symbolsCheckbox = screen.getByLabelText('Special characters') as HTMLInputElement;
    expect(symbolsCheckbox.checked).toBe(false);
  });

  it('trims multi-password pwgen output down to a single password', async () => {
    vi.mocked(window.gopass.pwgen).mockResolvedValueOnce('FirstPass123456789012345 SecondPass987654321098765');

    await act(async () => {
      render(<QuickCreatePopup config={mockConfig} />);
    });

    const pwdInput = screen.getByLabelText('Password') as HTMLInputElement;
    expect(pwdInput.value).toBe('FirstPass123456789012345');
  });

  it('regenerates password with --symbols when Special characters is toggled on', async () => {
    await act(async () => {
      render(<QuickCreatePopup config={mockConfig} />);
    });

    vi.mocked(window.gopass.pwgen).mockResolvedValueOnce('Symb!olPass#1234567890ab');

    await act(async () => {
      fireEvent.click(screen.getByLabelText('Special characters'));
    });

    expect(window.gopass.pwgen).toHaveBeenCalledWith('-1 --symbols 24 1');
  });

  it('switches to PIN mode and generates numeric PIN', async () => {
    await act(async () => {
      render(<QuickCreatePopup config={mockConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'PIN' }));
    });

    expect(screen.getByLabelText('Authority')).toBeInTheDocument();
    expect(screen.getByLabelText('Name')).toBeInTheDocument();
    const pinInput = screen.getByLabelText('PIN') as HTMLInputElement;
    expect(pinInput.value).toMatch(/^\d{4}$/);

    await act(async () => {
      fireEvent.click(screen.getByText('6 digits'));
    });
    expect(pinInput.value).toMatch(/^\d{6}$/);
  });

  it('warns when secret already exists at computed path', async () => {
    await act(async () => {
      render(<QuickCreatePopup config={mockConfig} />);
    });

    await act(async () => {
      fireEvent.change(screen.getByLabelText('Domain / URL'), { target: { value: 'existing.com' } });
      fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'alice' } });
    });

    expect(screen.getByRole('status')).toHaveTextContent(/already exists/i);
    expect(screen.getByRole('button', { name: /Overwrite & Copy/i })).toBeInTheDocument();
  });

  it('submits website secret with redundant metadata, copies password, and closes popup', async () => {
    await act(async () => {
      render(<QuickCreatePopup config={mockConfig} />);
    });

    await act(async () => {
      fireEvent.change(screen.getByLabelText('Domain / URL'), {
        target: { value: 'https://www.github.com/signup' },
      });
      fireEvent.change(screen.getByLabelText('Username'), {
        target: { value: 'bob@example.com' },
      });
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Create & Copy/i }));
    });

    expect(window.gopass.quickCreateSecret).toHaveBeenCalledWith(
      'websites/github.com/bob@example.com',
      'GeneratedPass1234567890ab',
      { username: 'bob@example.com', url: 'https://www.github.com/signup' },
      ''
    );
    expect(window.clipboard.writeText).toHaveBeenCalledWith('GeneratedPass1234567890ab', true);
    expect(window.windowControl.hideQuickCreate).toHaveBeenCalled();
  });

  it('hands off current draft to Dashboard Full Editor', async () => {
    draftToReturn = { type: 'website', domain: 'stripe.com', username: 'dev@acme.com' };

    await act(async () => {
      render(<QuickCreatePopup config={mockConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Full Editor/i }));
    });

    expect(window.windowControl.openDashboard).toHaveBeenCalledWith({
      action: 'create',
      draft: {
        type: 'website',
        domain: 'stripe.com',
        username: 'dev@acme.com',
        path: 'websites/stripe.com/dev@acme.com',
        password: 'GeneratedPass1234567890ab',
        metadata: { username: 'dev@acme.com', url: 'https://stripe.com' },
      },
    });
    expect(window.windowControl.hideQuickCreate).toHaveBeenCalled();
  });

  it('hides popup on Escape key', async () => {
    await act(async () => {
      render(<QuickCreatePopup config={mockConfig} />);
    });

    await act(async () => {
      fireEvent.keyDown(window, { key: 'Escape' });
    });

    expect(window.windowControl.hideQuickCreate).toHaveBeenCalled();
  });

  it('opens unstructured paste ingestion flow and parses/approves draft', async () => {
    const ingestParse = vi.fn().mockResolvedValue({
      sessionId: 'qc-sess-1',
      source: 'local-llm',
      draft: {
        path: 'logins/acme.io/dev',
        type: 'login',
        tags: ['work'],
        metadata: { username: 'dev@acme.io' },
        body: 'Onboarding email body',
        confidence: 0.91,
        warnings: [],
      },
    });
    const ingestApprove = vi.fn().mockResolvedValue({
      saved: true,
      path: 'logins/acme.io/dev',
      entryId: 'logins/acme.io/dev',
      warnings: [],
      source: 'local-llm',
    });

    window.ai = {
      ingestParse,
      ingestApprove,
      ingestCancel: vi.fn().mockResolvedValue(true),
    } as any;

    await act(async () => {
      render(<QuickCreatePopup config={mockConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Paste unstructured text/i }));
    });

    const textarea = screen.getByLabelText('Paste unstructured text');
    await act(async () => {
      fireEvent.change(textarea, {
        target: { value: 'Login: https://acme.io\nUser: dev@acme.io' },
      });
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Parse Draft/i }));
    });

    expect(ingestParse).toHaveBeenCalledWith(
      'Login: https://acme.io\nUser: dev@acme.io',
      ['websites/existing.com/alice'],
      undefined
    );
    expect(screen.getByText('Local LLM')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Approve & Save/i }));
    });

    expect(ingestApprove).toHaveBeenCalledWith(
      'qc-sess-1',
      expect.objectContaining({ path: 'logins/acme.io/dev', type: 'login' }),
      undefined
    );
    expect(window.windowControl.hideQuickCreate).toHaveBeenCalled();
  });

  it('skips decrypting locked void-native index on mount and loads when unlocked', async () => {
    const listEntries = vi.fn().mockResolvedValue([
      {
        id: 'u1',
        path: 'websites/existing.com/alice',
        type: 'login',
        tags: [],
        updatedAt: 1,
        brokerable: false,
        vaultId: 'personal',
      },
    ]);
    const listVaults = vi.fn().mockResolvedValue([
      {
        id: 'personal',
        alias: 'personal',
        kind: 'void-native',
        supportsEncryptedIndex: true,
        supportsNativePQ: true,
        isDefault: true,
        indexLocked: true,
      },
    ]);
    (window as any).vault = {
      listVaults,
      listEntries,
    };

    try {
      let unmount!: () => void;
      await act(async () => {
        const res = render(<QuickCreatePopup config={mockConfig} />);
        unmount = res.unmount;
      });
      // Locked index must NEVER be decrypted on mount (no splash-screen PIN prompt)
      expect(listEntries).not.toHaveBeenCalled();
      unmount();

      // Unlocked index loads existingSecrets immediately with zero prompts
      listVaults.mockResolvedValueOnce([
        {
          id: 'personal',
          alias: 'personal',
          kind: 'void-native',
          supportsEncryptedIndex: true,
          supportsNativePQ: true,
          isDefault: true,
          indexLocked: false,
        },
      ]);
      await act(async () => {
        render(<QuickCreatePopup config={mockConfig} />);
      });
      expect(listEntries).toHaveBeenCalledTimes(1);
      expect(listEntries).toHaveBeenCalledWith('personal');

      await act(async () => {
        fireEvent.change(screen.getByLabelText('Domain / URL'), { target: { value: 'existing.com' } });
        fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'alice' } });
      });
      expect(screen.getByRole('status')).toHaveTextContent(/already exists/i);
    } finally {
      delete (window as any).vault;
    }
  });
});
