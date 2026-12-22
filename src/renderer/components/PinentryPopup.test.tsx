import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import PinentryPopup from './PinentryPopup';
import { PinentryRequest } from '../../main/pinentryServer';

describe('PinentryPopup Component', () => {
  const mockConfig = {
    version: '1.0.0',
    application: {
      start_at_login: true,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 30,
      global_hotkey: 'CommandOrControl+Shift+P',
      show_dashboard_on_startup: true,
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
    theme: { mode: 'dark', seasonal_effects: 'off' },
  } as any;

  let promptHandler: ((req: PinentryRequest) => void) | null = null;
  let respondMock: ReturnType<typeof vi.fn>;
  let resizeMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.clearAllMocks();
    promptHandler = null;
    respondMock = vi.fn().mockResolvedValue(undefined);
    resizeMock = vi.fn().mockResolvedValue(undefined);
    window.pinentry = {
      onPrompt: vi.fn((cb) => {
        promptHandler = cb;
        return () => {
          promptHandler = null;
        };
      }),
      getActivePrompt: vi.fn().mockResolvedValue(null),
      resize: resizeMock,
      respond: respondMock,
      getStatus: vi.fn(),
      testPrompt: vi.fn(),
    };
  });

  const emitPrompt = async (overrides: Partial<PinentryRequest>) => {
    const req: PinentryRequest = {
      action: 'getpin',
      title: 'Unlock Key',
      desc: 'Please enter passphrase:\n"Alice <alice@example.com>"',
      prompt: 'Passphrase:',
      error: '',
      okLabel: '',
      cancelLabel: '',
      notOkLabel: '',
      repeatPrompt: '',
      repeatError: '',
      qualityBar: '',
      keyInfo: '',
      ...overrides,
    };
    await act(async () => {
      promptHandler?.(req);
    });
  };

  it('submits passphrase on form submit and toggles visibility', async () => {
    render(<PinentryPopup config={mockConfig} />);
    await emitPrompt({});

    expect(screen.getByText('Unlock Key')).toBeInTheDocument();
    expect(screen.getByText('"Alice <alice@example.com>"')).toBeInTheDocument();

    const input = screen.getByLabelText('Passphrase') as HTMLInputElement;
    expect(input.type).toBe('password');

    await act(async () => {
      fireEvent.click(screen.getByLabelText('Show passphrase'));
    });
    expect(input.type).toBe('text');

    await act(async () => {
      fireEvent.change(input, { target: { value: 'super-secret' } });
      fireEvent.click(screen.getByRole('button', { name: /Unlock/i }));
    });

    expect(respondMock).toHaveBeenCalledWith({ ok: true, pin: 'super-secret' });
  });

  it('shows inline error on SETERROR retry and cancels on Escape', async () => {
    render(<PinentryPopup config={mockConfig} />);
    await emitPrompt({ error: 'Bad Passphrase (try 2 of 3)' });

    expect(screen.getByRole('alert')).toHaveTextContent('Bad Passphrase (try 2 of 3)');

    await act(async () => {
      fireEvent.keyDown(window, { key: 'Escape' });
    });

    expect(respondMock).toHaveBeenCalledWith({
      ok: false,
      errorCode: 83886179,
      errorMessage: 'Operation cancelled',
    });
  });

  it('validates SETREPEAT mismatch before submitting', async () => {
    render(<PinentryPopup config={mockConfig} />);
    await emitPrompt({
      repeatPrompt: 'Repeat passphrase:',
      repeatError: 'Entries did not match',
    });

    const input1 = screen.getByLabelText('Passphrase');
    const input2 = screen.getByLabelText('Repeat passphrase');

    await act(async () => {
      fireEvent.change(input1, { target: { value: 'abc123' } });
      fireEvent.change(input2, { target: { value: 'xyz987' } });
      fireEvent.click(screen.getByRole('button', { name: /Unlock/i }));
    });

    expect(respondMock).not.toHaveBeenCalled();
    expect(screen.getByRole('alert')).toHaveTextContent('Entries did not match');
  });

  it('handles confirm dialog with optional NOTOK button and message dialog', async () => {
    render(<PinentryPopup config={mockConfig} />);
    await emitPrompt({
      action: 'confirm',
      desc: 'Trust this key?',
      okLabel: '_Yes',
      notOkLabel: '_No',
      cancelLabel: '_Cancel',
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'No' }));
    });
    expect(respondMock).toHaveBeenCalledWith({
      ok: false,
      errorCode: 83886357,
      errorMessage: 'Not confirmed',
    });

    respondMock.mockClear();
    await emitPrompt({
      action: 'message',
      desc: 'Key updated successfully.',
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /OK/i }));
    });
    expect(respondMock).toHaveBeenCalledWith({ ok: true });
  });

  it('renders multi-line smartcard description without scrollbar constraints', async () => {
    render(<PinentryPopup config={mockConfig} />);
    await emitPrompt({
      desc: 'Please unlock the card\nNumber: D2760001240103040006123456780000\nHolder: David Rivera\nCounter: 3',
    });

    expect(screen.getByText('Please unlock the card')).toBeInTheDocument();
    expect(screen.getByText('Number: D2760001240103040006123456780000')).toBeInTheDocument();
    expect(screen.getByText('Holder: David Rivera')).toBeInTheDocument();
    expect(screen.getByText('Counter: 3')).toBeInTheDocument();

    const descEl = screen.getByTestId('pinentry-description');
    const style = window.getComputedStyle(descEl);
    expect(['', 'none']).toContain(style.maxHeight);
    expect(style.overflowY).not.toBe('auto');
    expect(style.overflowY).not.toBe('scroll');
  });

  it('resizes native pinentry window to measured card height including after SETERROR remount', async () => {
    let measuredHeight = 412;
    const rectSpy = vi
      .spyOn(HTMLElement.prototype, 'getBoundingClientRect')
      .mockImplementation(() => ({
        x: 0,
        y: 0,
        top: 0,
        left: 0,
        right: 440,
        bottom: measuredHeight,
        width: 440,
        height: measuredHeight,
        toJSON: () => ({}),
      }));

    try {
      render(<PinentryPopup config={mockConfig} />);
      await emitPrompt({
        desc: 'Please unlock the card\nNumber: D2760001240103040006123456780000\nHolder: David Rivera\nCounter: 3',
      });

      expect(resizeMock).toHaveBeenCalledWith(432);

      resizeMock.mockClear();
      measuredHeight = 468;
      await emitPrompt({
        desc: 'Please unlock the card\nNumber: D2760001240103040006123456780000\nHolder: David Rivera\nCounter: 2',
        error: 'Bad PIN (2 tries remaining)',
      });

      expect(resizeMock).toHaveBeenCalledWith(488);
    } finally {
      rectSpy.mockRestore();
    }
  });
});
