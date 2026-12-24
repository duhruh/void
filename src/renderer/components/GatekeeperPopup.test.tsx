import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import GatekeeperPopup from './GatekeeperPopup';
import type { GatekeeperPromptRequest } from '../../main/gatekeeper/types';

const BIOMETRIC_FALLBACK_MARKER = 'BIOMETRIC_FALLBACK';

describe('GatekeeperPopup Component', () => {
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

  let promptHandler: ((req: GatekeeperPromptRequest) => void) | null = null;
  let dismissHandler: ((payload: { id?: string }) => void) | null = null;
  let respondMock: ReturnType<typeof vi.fn>;
  let resizeMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.clearAllMocks();
    promptHandler = null;
    dismissHandler = null;
    respondMock = vi.fn().mockResolvedValue(undefined);
    resizeMock = vi.fn().mockResolvedValue(undefined);
    window.gatekeeper = {
      onPrompt: vi.fn((cb) => {
        promptHandler = cb;
        return () => {
          promptHandler = null;
        };
      }),
      onDismiss: vi.fn((cb) => {
        dismissHandler = cb;
        return () => {
          dismissHandler = null;
        };
      }),
      getActivePrompt: vi.fn().mockResolvedValue(null),
      resize: resizeMock,
      respond: respondMock,
      getStatus: vi.fn(),
      testPrompt: vi.fn(),
      requestBiometric: vi.fn(),
      requestAgentConsent: vi.fn(),
    };
  });

  afterEach(() => {
    vi.useRealTimers();
    delete window.gatekeeper;
  });

  const emit = async (req: GatekeeperPromptRequest) => {
    await act(async () => {
      promptHandler?.(req);
    });
  };

  it('renders legacy-pin mode with verified caller attribution badge', async () => {
    render(<GatekeeperPopup config={mockConfig} />);
    await emit({
      id: 'pin-1',
      mode: 'legacy-pin',
      caller: {
        pid: 4242,
        processName: 'gpg-agent',
        executablePath: '/usr/bin/gpg-agent',
        verified: true,
        transport: 'unix-socket',
        parentChain: [{ pid: 1001, processName: 'git' }],
      },
      payload: {
        action: 'getpin',
        title: 'Unlock GPG Key',
        desc: 'Please enter passphrase',
        prompt: 'Passphrase:',
        error: '',
        okLabel: '',
        cancelLabel: '',
        notOkLabel: '',
        repeatPrompt: '',
        repeatError: '',
        qualityBar: '',
        keyInfo: '',
      },
    });

    const badge = screen.getByTestId('gatekeeper-caller-badge');
    expect(badge).toHaveAttribute('data-verified', 'true');
    expect(badge).toHaveTextContent('gpg-agent · PID 4242');

    const input = screen.getByLabelText('Passphrase') as HTMLInputElement;
    await act(async () => {
      fireEvent.change(input, { target: { value: 'my-pin' } });
      fireEvent.click(screen.getByRole('button', { name: /Unlock/i }));
    });

    expect(respondMock).toHaveBeenCalledWith({
      id: 'pin-1',
      ok: true,
      decision: 'approved',
      pin: 'my-pin',
    });
  });

  it('renders age-plugin touch waiting state and handles dismiss & cancel', async () => {
    render(<GatekeeperPopup config={mockConfig} />);
    await emit({
      id: 'age-touch-1',
      mode: 'age-plugin',
      payload: {
        kind: 'touch',
        plugin: 'yubikey',
        message: 'Touch your YubiKey…',
        title: 'Touch your YubiKey…',
        allowDismiss: true,
      },
    });

    expect(screen.getByTestId('gatekeeper-card-age-plugin')).toBeInTheDocument();
    expect(screen.getByTestId('age-touch-indicator')).toBeInTheDocument();
    expect(screen.getByText('age-plugin-yubikey')).toBeInTheDocument();
    expect(screen.getAllByText('Touch your YubiKey…').length).toBeGreaterThanOrEqual(1);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Cancel \(Esc\)/i }));
    });
    expect(respondMock).toHaveBeenCalledWith({
      id: 'age-touch-1',
      ok: false,
      decision: 'cancelled',
      errorCode: 83886179,
      errorMessage: 'Operation cancelled',
    });

    // External dismiss clears the active card
    await emit({
      id: 'age-touch-2',
      mode: 'age-plugin',
      payload: { kind: 'touch', plugin: 'yubikey', message: 'Touch again…' },
    });
    expect(screen.getByTestId('age-touch-indicator')).toBeInTheDocument();
    await act(async () => {
      dismissHandler?.({ id: 'age-touch-2' });
    });
    expect(screen.queryByTestId('age-touch-indicator')).not.toBeInTheDocument();
  });

  it('renders age-plugin request-secret, confirm, and msg prompts', async () => {
    render(<GatekeeperPopup config={mockConfig} />);

    // request-secret
    await emit({
      id: 'age-sec-1',
      mode: 'age-plugin',
      payload: {
        kind: 'request-secret',
        plugin: 'fido2-hmac',
        message: 'Enter FIDO2 PIN',
        secretLabel: 'FIDO2 PIN',
        confirmLabel: 'Submit PIN',
        rejectLabel: 'Abort',
      },
    });
    const secretInput = screen.getByLabelText('FIDO2 PIN') as HTMLInputElement;
    expect(secretInput.type).toBe('password');
    await act(async () => {
      fireEvent.click(screen.getByLabelText('Show passphrase'));
    });
    expect(secretInput.type).toBe('text');
    await act(async () => {
      fireEvent.change(secretInput, { target: { value: '998877' } });
      fireEvent.click(screen.getByRole('button', { name: 'Submit PIN' }));
    });
    expect(respondMock).toHaveBeenCalledWith({
      id: 'age-sec-1',
      ok: true,
      decision: 'approved',
      secret: '998877',
    });

    // confirm
    respondMock.mockClear();
    await emit({
      id: 'age-cfm-1',
      mode: 'age-plugin',
      payload: {
        kind: 'confirm',
        plugin: 'tpm',
        message: 'Allow TPM unseal?',
        confirmLabel: 'Allow',
        rejectLabel: 'Block',
      },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Block' }));
    });
    expect(respondMock).toHaveBeenCalledWith({
      id: 'age-cfm-1',
      ok: false,
      decision: 'denied',
      errorCode: 83886357,
      errorMessage: 'Not confirmed',
    });

    // msg
    respondMock.mockClear();
    await emit({
      id: 'age-msg-1',
      mode: 'age-plugin',
      payload: {
        kind: 'msg',
        plugin: 'se',
        message: 'Secure Enclave ready.',
        confirmLabel: 'Got it',
      },
    });
    expect(screen.getByText('Secure Enclave ready.')).toBeInTheDocument();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Got it' }));
    });
    expect(respondMock).toHaveBeenCalledWith({
      id: 'age-msg-1',
      ok: true,
      decision: 'approved',
    });
  });

  it('renders biometric mode with verify, fallback, and cancel actions', async () => {
    render(<GatekeeperPopup config={mockConfig} />);
    await emit({
      id: 'bio-1',
      mode: 'biometric',
      payload: {
        mechanism: 'windows-hello',
        title: 'Unlock Convenience Vault',
        reason: 'Verify identity to unlock local cache.',
        vaultAlias: 'personal-cache',
        fallbackAvailable: true,
      },
    });

    expect(screen.getByTestId('gatekeeper-card-biometric')).toBeInTheDocument();
    expect(screen.getByText('Windows Hello')).toBeInTheDocument();
    expect(screen.getByText('personal-cache')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Verify with Biometrics/i }));
    });
    expect(respondMock).toHaveBeenCalledWith({
      id: 'bio-1',
      ok: true,
      decision: 'approved',
    });

    respondMock.mockClear();
    await emit({
      id: 'bio-2',
      mode: 'biometric',
      payload: {
        mechanism: 'touch-id',
        reason: 'Verify identity.',
        fallbackAvailable: true,
      },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Use Passphrase' }));
    });
    expect(respondMock).toHaveBeenCalledWith({
      id: 'bio-2',
      ok: false,
      decision: 'denied',
      errorMessage: BIOMETRIC_FALLBACK_MARKER,
    });
  });

  it('enforces safe default focus, arming delay, and Enter-key protection on agent-consent cards', async () => {
    render(<GatekeeperPopup config={mockConfig} agentConsentArmDelayMs={500} />);
    await emit({
      id: 'agent-1',
      mode: 'agent-consent',
      caller: {
        pid: 8888,
        processName: 'node',
        executablePath: 'C:\\Program Files\\nodejs\\node.exe',
        verified: false,
        transport: 'named-pipe',
        parentChain: [{ pid: 1200, processName: 'code.exe' }],
      },
      payload: {
        targetHandle: 'void://prod/github-token',
        allowedHosts: ['api.github.com', 'uploads.github.com'],
        injectMode: 'raw_lease',
        requestedTtlSeconds: 300,
        requireTouch: true,
        reason: 'Create release tag for v2.0',
      },
    });

    await act(async () => {
      vi.advanceTimersByTime(30);
    });

    // Unverified caller warning + break-glass details rendered
    const badge = screen.getByTestId('gatekeeper-caller-badge');
    expect(badge).toHaveAttribute('data-verified', 'false');
    expect(badge).toHaveTextContent('Unverified · PID 8888');
    expect(badge).toHaveTextContent('code.exe (1200)');
    expect(screen.getByTestId('agent-target-handle')).toHaveTextContent('void://prod/github-token');
    expect(screen.getByText('api.github.com')).toBeInTheDocument();
    expect(screen.getByText('uploads.github.com')).toBeInTheDocument();
    expect(screen.getByText('Break-Glass Raw Lease')).toBeInTheDocument();
    expect(screen.getByText('Touch required')).toBeInTheDocument();

    const denyBtn = screen.getByRole('button', { name: 'Deny' });
    const approveOnceBtn = screen.getByRole('button', { name: 'Approve Once' });
    const approveTtlBtn = screen.getByRole('button', { name: 'Approve for 5m' });

    // Critical safety invariant: Deny is focused, Approve buttons are disabled during arming window
    expect(document.activeElement).toBe(denyBtn);
    expect(approveOnceBtn).toBeDisabled();
    expect(approveTtlBtn).toBeDisabled();

    // Accidental Enter key during arming window cannot approve
    await act(async () => {
      fireEvent.keyDown(window, { key: 'Enter' });
    });
    expect(respondMock).not.toHaveBeenCalled();

    // Clicking disabled approve buttons during arming window cannot approve
    await act(async () => {
      fireEvent.click(approveOnceBtn);
      fireEvent.click(approveTtlBtn);
    });
    expect(respondMock).not.toHaveBeenCalled();

    // After 500ms arming delay elapses, approvals unlock
    await act(async () => {
      vi.advanceTimersByTime(500);
    });
    expect(approveOnceBtn).toBeEnabled();
    expect(approveTtlBtn).toBeEnabled();

    // Still: pressing Enter while Deny or body is focused must NEVER approve
    await act(async () => {
      fireEvent.keyDown(window, { key: 'Enter' });
    });
    expect(respondMock).not.toHaveBeenCalled();

    // Explicit click on Approve for 5m works with requested TTL
    await act(async () => {
      fireEvent.click(approveTtlBtn);
    });
    expect(respondMock).toHaveBeenCalledWith({
      id: 'agent-1',
      ok: true,
      decision: 'approved_ttl',
      leaseTtlSeconds: 300,
    });
  });

  it('denies agent-consent immediately on Escape and supports Approve Once', async () => {
    render(<GatekeeperPopup config={mockConfig} agentConsentArmDelayMs={500} />);
    await emit({
      id: 'agent-2',
      mode: 'agent-consent',
      caller: {
        pid: 5150,
        processName: 'claude',
        executablePath: '/usr/local/bin/claude',
        verified: true,
        transport: 'unix-socket',
      },
      payload: {
        targetHandle: 'void://dev/openai-key',
        allowedHosts: ['api.openai.com'],
        injectMode: 'http_header',
        requestedTtlSeconds: 60,
      },
    });

    // Escape denies immediately even before arming completes
    await act(async () => {
      fireEvent.keyDown(window, { key: 'Escape' });
    });
    expect(respondMock).toHaveBeenCalledWith({
      id: 'agent-2',
      ok: false,
      decision: 'denied',
      errorCode: 83886179,
      errorMessage: 'Access denied by user',
    });

    respondMock.mockClear();
    await emit({
      id: 'agent-3',
      mode: 'agent-consent',
      payload: {
        targetHandle: 'void://dev/openai-key',
        allowedHosts: ['api.openai.com'],
        injectMode: 'env_subprocess',
        requestedTtlSeconds: 0,
      },
    });
    await act(async () => {
      vi.advanceTimersByTime(550);
    });
    expect(screen.getByText('Ephemeral Subprocess')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Approve for/i })).not.toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Approve Once' }));
    });
    expect(respondMock).toHaveBeenCalledWith({
      id: 'agent-3',
      ok: true,
      decision: 'approved_once',
    });
  });

  it('maps Gatekeeper modes to functional ambient states without green card glow', async () => {
    render(<GatekeeperPopup config={mockConfig} />);

    // Biometric stays calm idle (emerald reserved strictly for badges/checkmarks)
    await emit({
      id: 'bio-ambient',
      mode: 'biometric',
      payload: {
        mechanism: 'windows-hello',
        reason: 'Unlock vault',
      },
    });
    expect(screen.getByTestId('gatekeeper-card-biometric')).toHaveAttribute(
      'data-ambient-state',
      'idle'
    );

    // Verified scoped agent consent uses calm agent-lease edge state
    await emit({
      id: 'agent-lease-ambient',
      mode: 'agent-consent',
      caller: {
        pid: 1234,
        processName: 'void-broker',
        executablePath: '/usr/bin/void-broker',
        verified: true,
        transport: 'unix-socket',
      },
      payload: {
        targetHandle: 'void://dev/api-key',
        allowedHosts: ['api.example.com'],
        injectMode: 'http_header',
        requestedTtlSeconds: 300,
      },
    });
    expect(screen.getByTestId('gatekeeper-card-agent-consent')).toHaveAttribute(
      'data-ambient-state',
      'agent-lease'
    );

    // Break-glass raw lease or unverified caller escalates to firewall-alert amber-coral glow
    await emit({
      id: 'agent-alert-ambient',
      mode: 'agent-consent',
      caller: {
        pid: 5678,
        processName: 'unknown-proc',
        executablePath: '/tmp/unknown',
        verified: false,
        transport: 'unix-socket',
      },
      payload: {
        targetHandle: 'void://prod/root-key',
        allowedHosts: ['*'],
        injectMode: 'raw_lease',
        requestedTtlSeconds: 60,
      },
    });
    expect(screen.getByTestId('gatekeeper-card-agent-consent')).toHaveAttribute(
      'data-ambient-state',
      'firewall-alert'
    );
  });
});
