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
    theme: { mode: 'dark' },
  } as any;

  let promptHandler: ((req: PinentryRequest) => void) | null = null;
  let respondMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.clearAllMocks();
    promptHandler = null;
    respondMock = vi.fn().mockResolvedValue(undefined);
    window.pinentry = {
      onPrompt: vi.fn((cb) => {
        promptHandler = cb;
        return () => {
          promptHandler = null;
        };
      }),
      getActivePrompt: vi.fn().mockResolvedValue(null),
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
});
