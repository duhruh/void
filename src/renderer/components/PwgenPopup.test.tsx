import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import PwgenPopup from './PwgenPopup';

describe('PwgenPopup Component', () => {
  const mockConfig = {
    version: '1.0.0',
    application: {
      pwgen_arguments: '20 -n',
    },
    theme: { mode: 'system', seasonal_effects: 'off' },
  } as any;

  beforeEach(() => {
    vi.clearAllMocks();

    // Mock window contextBridge APIs
    window.gopass = {
      pwgen: vi.fn().mockResolvedValue('randompwd12345'),
    } as any;

    window.windowControl = {
      hidePwgen: vi.fn().mockResolvedValue(undefined),
      onShowPwgen: vi.fn(() => vi.fn()),
    } as any;

    // Mock clipboard
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: vi.fn().mockResolvedValue(undefined),
      },
      writable: true,
      configurable: true,
    });
  });

  it('renders title and generates password on mount', async () => {
    await act(async () => {
      render(<PwgenPopup config={mockConfig} />);
    });

    expect(screen.getByText(/One-Time Password/i)).toBeInTheDocument();
    expect(window.gopass.pwgen).toHaveBeenCalledWith('20 -n');
    expect(await screen.findByText('randompwd12345')).toBeInTheDocument();
  });

  it('copies generated password to clipboard on Copy click', async () => {
    await act(async () => {
      render(<PwgenPopup config={mockConfig} />);
    });

    const copyBtn = screen.getByRole('button', { name: /Copy/ });
    await act(async () => {
      fireEvent.click(copyBtn);
    });

    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('randompwd12345');
  });

  it('regenerates password on Re-roll click', async () => {
    vi.mocked(window.gopass.pwgen)
      .mockResolvedValueOnce('firstpwd')
      .mockResolvedValueOnce('secondpwd');

    await act(async () => {
      render(<PwgenPopup config={mockConfig} />);
    });

    expect(await screen.findByText('firstpwd')).toBeInTheDocument();

    const rerollBtn = screen.getByRole('button', { name: /Re-roll/ });
    await act(async () => {
      fireEvent.click(rerollBtn);
    });

    expect(await screen.findByText('secondpwd')).toBeInTheDocument();
    expect(window.gopass.pwgen).toHaveBeenCalledTimes(2);
  });

  it('supports natural-language constraint mode and displays validation errors', async () => {
    window.workflows = {
      constraintPwgen: vi
        .fn()
        .mockResolvedValueOnce({
          ok: true,
          value: 'tvremote2345',
          spec: {
            mode: 'password',
            length: 12,
            wordCount: 4,
            separator: '-',
            capitalize: false,
            includeNumber: false,
            useLower: true,
            useUpper: false,
            useDigits: true,
            useSymbols: false,
            avoidAmbiguous: true,
            excludedChars: '',
            easyToType: true,
          },
          source: 'deterministic',
          entropyBits: 59,
          warnings: [],
          summary: ['12 chars', 'a-z · 0-9', 'easy-to-type'],
        })
        .mockResolvedValueOnce({
          ok: false,
          code: 'LENGTH_TOO_SHORT',
          error: 'Password length must be at least 8 characters (requested 4).',
        }),
    } as any;

    await act(async () => {
      render(<PwgenPopup config={mockConfig} />);
    });

    fireEvent.click(screen.getByTestId('pwgen-constraint-toggle'));
    const input = screen.getByLabelText('Password constraints');
    fireEvent.change(input, { target: { value: 'easy to type on a TV remote' } });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Re-roll/ }));
    });

    expect(window.workflows?.constraintPwgen).toHaveBeenCalledWith({
      prompt: 'easy to type on a TV remote',
    });
    expect(await screen.findByText('tvremote2345')).toBeInTheDocument();
    expect(screen.getByText('easy-to-type')).toBeInTheDocument();

    fireEvent.change(input, { target: { value: '4 chars' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Re-roll/ }));
    });
    expect(await screen.findByTestId('pwgen-constraint-error')).toHaveTextContent(
      /at least 8 characters/i
    );
  });
});
