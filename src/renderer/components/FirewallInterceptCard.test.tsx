import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { ThemeProvider, createTheme } from '@mui/material';
import '@testing-library/jest-dom';
import FirewallInterceptCard from './FirewallInterceptCard';
import type { FirewallInterceptView } from '../../main/firewall/interceptController';

const darkTheme = createTheme({ palette: { mode: 'dark' } });
const lightTheme = createTheme({ palette: { mode: 'light' } });

const sampleVaultIntercept: FirewallInterceptView = {
  sessionId: 'sess-vault-1',
  decision: {
    action: 'warn',
    matchedHandles: ['void://work/openai-api-key'],
    detectedTypes: ['vault_secret', 'openai_key'],
    targetApp: 'Chrome',
    targetOrigin: 'https://chatgpt.com',
    reason: 'Matched 1 vault secret before pasting into https://chatgpt.com.',
  },
  canSwapHandle: true,
  createdAt: '2026-12-24T21:00:00.000Z',
};

const samplePatternOnlyIntercept: FirewallInterceptView = {
  sessionId: 'sess-pattern-1',
  decision: {
    action: 'warn',
    matchedHandles: [],
    detectedTypes: ['github_token'],
    targetApp: 'Slack',
    reason: 'Detected unstored sensitive pattern (github_token) before pasting into Slack.',
  },
  canSwapHandle: false,
  createdAt: '2026-12-24T21:05:00.000Z',
};

describe('FirewallInterceptCard', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders amber-coral firewall-alert state, handles, type chips, and destination metadata', () => {
    render(
      <ThemeProvider theme={darkTheme}>
        <FirewallInterceptCard intercept={sampleVaultIntercept} onResolve={vi.fn()} />
      </ThemeProvider>
    );

    expect(screen.getByTestId('firewall-intercept-root')).toHaveAttribute(
      'data-ambient-state',
      'firewall-alert'
    );
    expect(screen.getByTestId('firewall-intercept-card')).toHaveAttribute(
      'data-ambient-state',
      'firewall-alert'
    );
    expect(screen.getByTestId('firewall-alert-accent-bar')).toBeInTheDocument();
    expect(screen.getByTestId('firewall-target-app')).toHaveTextContent('Chrome');
    expect(screen.getByTestId('firewall-target-origin')).toHaveTextContent('https://chatgpt.com');
    expect(screen.getByTestId('firewall-type-vault_secret')).toHaveTextContent('Vault Secret');
    expect(screen.getByTestId('firewall-type-openai_key')).toHaveTextContent('OpenAI API Key');
    expect(
      screen.getByTestId('firewall-handle-void://work/openai-api-key')
    ).toHaveTextContent('void://work/openai-api-key');
    expect(screen.getByTestId('firewall-action-swap')).toBeInTheDocument();
  });

  it('focuses Redact by default (never Allow Once) and Enter triggers Redact safely', async () => {
    const onResolve = vi.fn().mockResolvedValue(undefined);
    render(
      <ThemeProvider theme={lightTheme}>
        <FirewallInterceptCard intercept={sampleVaultIntercept} onResolve={onResolve} />
      </ThemeProvider>
    );

    const redactBtn = screen.getByTestId('firewall-action-redact');
    const allowOnceBtn = screen.getByTestId('firewall-action-allow-once');

    await waitFor(() => {
      expect(redactBtn).toHaveFocus();
    });
    expect(allowOnceBtn).not.toHaveFocus();

    fireEvent.keyDown(redactBtn, { key: 'Enter' });
    await waitFor(() => {
      expect(onResolve).toHaveBeenCalledWith('sess-vault-1', 'redact');
    });
    expect(onResolve).not.toHaveBeenCalledWith('sess-vault-1', 'allow_once');
  });

  it('triggers cancel safely on Escape', async () => {
    const onResolve = vi.fn().mockResolvedValue(undefined);
    const onDismiss = vi.fn();
    render(
      <ThemeProvider theme={darkTheme}>
        <FirewallInterceptCard
          intercept={sampleVaultIntercept}
          onResolve={onResolve}
          onDismiss={onDismiss}
        />
      </ThemeProvider>
    );

    fireEvent.keyDown(screen.getByTestId('firewall-intercept-root'), { key: 'Escape' });
    await waitFor(() => {
      expect(onResolve).toHaveBeenCalledWith('sess-vault-1', 'cancel');
      expect(onDismiss).toHaveBeenCalledTimes(1);
    });
  });

  it('hides Swap for void:// Handle when canSwapHandle is false and dispatches all actions', async () => {
    const onResolve = vi.fn().mockResolvedValue(undefined);
    const { rerender } = render(
      <ThemeProvider theme={darkTheme}>
        <FirewallInterceptCard intercept={samplePatternOnlyIntercept} onResolve={onResolve} />
      </ThemeProvider>
    );

    expect(screen.queryByTestId('firewall-action-swap')).not.toBeInTheDocument();

    rerender(
      <ThemeProvider theme={darkTheme}>
        <FirewallInterceptCard intercept={sampleVaultIntercept} onResolve={onResolve} />
      </ThemeProvider>
    );

    fireEvent.click(screen.getByTestId('firewall-action-swap'));
    await waitFor(() => {
      expect(onResolve).toHaveBeenCalledWith('sess-vault-1', 'swap_handle');
    });

    fireEvent.click(screen.getByTestId('firewall-action-allow-once'));
    await waitFor(() => {
      expect(onResolve).toHaveBeenCalledWith('sess-vault-1', 'allow_once');
    });

    fireEvent.click(screen.getByTestId('firewall-action-trust-destination'));
    await waitFor(() => {
      expect(onResolve).toHaveBeenCalledWith('sess-vault-1', 'trust_destination');
    });
  });

  it('supports uncontrolled IPC mode via window.firewall', async () => {
    const resolveIntercept = vi.fn().mockResolvedValue({
      ok: true,
      sessionId: sampleVaultIntercept.sessionId,
      action: 'redact',
      decision: 'redacted',
    });
    window.firewall = {
      getStatus: vi.fn(),
      getIntercept: vi.fn().mockResolvedValue(sampleVaultIntercept),
      resolveIntercept,
      onInterceptChanged: vi.fn().mockReturnValue(() => {}),
    };

    render(
      <ThemeProvider theme={darkTheme}>
        <FirewallInterceptCard />
      </ThemeProvider>
    );

    const redactBtn = await screen.findByTestId('firewall-action-redact');
    fireEvent.click(redactBtn);
    await waitFor(() => {
      expect(resolveIntercept).toHaveBeenCalledWith('sess-vault-1', 'redact');
    });
  });
});
